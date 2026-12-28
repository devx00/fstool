//! Read Android dynamic-partition `super` images (liblp metadata).
//!
//! Layout, from AOSP `system/core/fs_mgr/liblp/include/liblp/metadata_format.h`
//! (all fields little-endian, sectors are 512 bytes):
//!
//! ```text
//! 0      4096 reserved bytes
//! 4096   geometry block (4096 bytes, SHA-256 protected)
//! 8192   backup geometry block
//! 12288  primary metadata, one `metadata_max_size` area per slot
//! ...    backup metadata, one area per slot
//! ...    partition data (extents may also target other block devices)
//! ```
//!
//! Each metadata copy is a header (1.0/1.1: 128 bytes, 1.2: 256 bytes with
//! flags) plus four tables: partitions, extents (linear or zero), groups and
//! block devices; header and tables each carry a SHA-256. For every slot the
//! primary copy is used when it validates and the backup otherwise.
//!
//! [`open`] returns a [`Super`]. It is itself a [`BlockDevice`] over the raw
//! (un-sparsed) first device; [`Super::partition`] returns one logical
//! partition as a [`BlockDevice`]. The input, and every extra device, may be
//! an Android sparse image. Retrofit layouts, whose extents live on several
//! physical partitions, need the other devices through [`open_with`].

use crate::block::BlockDevice;
use crate::{Error, Result};
use purecrypto::hash::{Digest, Sha256};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};

const SECTOR: u64 = 512;
const RESERVED: u64 = 4096;
const GEOMETRY_SIZE: u64 = 4096;
const GEOMETRY_MAGIC: u32 = 0x616c_4467;
const GEOMETRY_STRUCT: usize = 52;
const HEADER_MAGIC: u32 = 0x414c_5030;
const MAJOR: u16 = 10;
const MINOR_MAX: u16 = 2;
const HEADER_V1_0: usize = 128;
const HEADER_V1_2: usize = 256;
const PARTITION_ENTRY: usize = 52;
const EXTENT_ENTRY: usize = 24;
const GROUP_ENTRY: usize = 48;
const BLOCK_DEVICE_ENTRY: usize = 64;
/// Most metadata slots accepted (devices use 2 or 3).
const MAX_SLOTS: u32 = 256;
/// Largest metadata area loaded; liblp images use 64 KiB to a few MiB.
const MAX_METADATA: u32 = 64 << 20;

const SPARSE_MAGIC: u32 = 0xed26_ff3a;
const SPARSE_HEADER: usize = 28;
const CHUNK_HEADER: usize = 12;

/// Partition attribute: mapped read-only.
pub const ATTR_READONLY: u32 = 1 << 0;
/// Partition attribute: the name gains the slot suffix at map time.
pub const ATTR_SLOT_SUFFIXED: u32 = 1 << 1;
/// Partition attribute (1.1+): updated by a snapshot-based OTA.
pub const ATTR_UPDATED: u32 = 1 << 2;
/// Partition attribute (1.1+): not mapped.
pub const ATTR_DISABLED: u32 = 1 << 3;
/// Header flag (1.2+): the device uses Virtual A/B.
pub const HEADER_FLAG_VIRTUAL_AB: u32 = 1 << 0;
/// Header flag (1.2+): overlayfs scratch space is active.
pub const HEADER_FLAG_OVERLAYS_ACTIVE: u32 = 1 << 1;
/// Group / block device flag: the name gains the slot suffix.
pub const FLAG_SLOT_SUFFIXED: u32 = 1 << 0;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("android-super: {reason}"))
}

fn le16(b: &[u8], off: usize) -> u16 {
    let mut w = [0; 2];
    if let Some(s) = off.checked_add(2).and_then(|e| b.get(off..e)) {
        w.copy_from_slice(s);
    }
    u16::from_le_bytes(w)
}

fn le32(b: &[u8], off: usize) -> u32 {
    let mut w = [0; 4];
    if let Some(s) = off.checked_add(4).and_then(|e| b.get(off..e)) {
        w.copy_from_slice(s);
    }
    u32::from_le_bytes(w)
}

fn le64(b: &[u8], off: usize) -> u64 {
    u64::from(le32(b, off)) | (u64::from(le32(b, off.saturating_add(4))) << 32)
}

fn name36(b: &[u8], off: usize) -> String {
    let field = off
        .checked_add(36)
        .and_then(|e| b.get(off..e))
        .unwrap_or(&[]);
    let end = field.iter().position(|&c| c == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// SHA-256 of `buf` with the 32 bytes at `hole` treated as zero.
fn sha256_with_hole(buf: &[u8], hole: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    let split = hole.min(buf.len());
    let resume = hole.saturating_add(32).min(buf.len());
    h.update(&buf[..split]);
    h.update(&[0u8; 32][..resume - split]);
    h.update(&buf[resume..]);
    h.finalize()
}

// ---------------------------------------------------------------------------
// Android sparse input
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum ChunkKind {
    Raw(u64),
    Fill([u8; 4]),
    Skip,
}

/// Chunk index of an Android sparse image.
struct SparseIndex {
    block: u64,
    /// `(first output block, kind)`, sorted; ends with a sentinel.
    chunks: Vec<(u64, ChunkKind)>,
    size: u64,
}

impl SparseIndex {
    /// Index a sparse image; `None` when the device is not one.
    fn parse(dev: &mut dyn BlockDevice) -> Result<Option<Self>> {
        let total = dev.total_size();
        if total < SPARSE_HEADER as u64 {
            return Ok(None);
        }
        let mut h = [0; SPARSE_HEADER];
        dev.read_at(0, &mut h)?;
        if le32(&h, 0) != SPARSE_MAGIC {
            return Ok(None);
        }
        if le16(&h, 4) != 1 {
            return Err(Error::Unsupported(
                "android-super: sparse image major version".into(),
            ));
        }
        let file_hdr = u64::from(le16(&h, 8));
        let chunk_hdr = u64::from(le16(&h, 10));
        let block = u64::from(le32(&h, 12));
        let total_blocks = u64::from(le32(&h, 16));
        let total_chunks = u64::from(le32(&h, 20));
        if file_hdr < SPARSE_HEADER as u64
            || chunk_hdr < CHUNK_HEADER as u64
            || block == 0
            || !block.is_multiple_of(4)
        {
            return Err(invalid("bad sparse image header"));
        }
        // Every chunk needs a header in the file.
        if total_chunks > total / chunk_hdr {
            return Err(invalid("sparse chunk count exceeds the file"));
        }
        let mut chunks = Vec::with_capacity(total_chunks as usize + 1);
        let (mut pos, mut out) = (file_hdr, 0u64);
        for _ in 0..total_chunks {
            let mut c = [0; CHUNK_HEADER];
            if pos.checked_add(chunk_hdr).is_none_or(|e| e > total) {
                return Err(invalid("truncated sparse chunk header"));
            }
            dev.read_at(pos, &mut c)?;
            let blocks = u64::from(le32(&c, 4));
            let body = u64::from(le32(&c, 8))
                .checked_sub(chunk_hdr)
                .ok_or_else(|| invalid("bad sparse chunk size"))?;
            let data = pos + chunk_hdr;
            if body > total - data {
                return Err(invalid("sparse chunk extends past the file"));
            }
            let kind = match le16(&c, 0) {
                0xcac1 => {
                    if body != blocks * block {
                        return Err(invalid("bad raw sparse chunk size"));
                    }
                    Some(ChunkKind::Raw(data))
                }
                0xcac2 => {
                    if body < 4 {
                        return Err(invalid("bad fill sparse chunk size"));
                    }
                    let mut v = [0; 4];
                    dev.read_at(data, &mut v)?;
                    Some(ChunkKind::Fill(v))
                }
                0xcac3 => Some(ChunkKind::Skip),
                0xcac4 => None,
                _ => return Err(invalid("unknown sparse chunk type")),
            };
            if let Some(kind) = kind {
                chunks.push((out, kind));
                out += blocks;
                if out > total_blocks {
                    return Err(invalid("sparse chunks exceed the image size"));
                }
            }
            pos = data + body;
        }
        if out < total_blocks {
            chunks.push((out, ChunkKind::Skip));
        }
        chunks.push((total_blocks, ChunkKind::Skip));
        Ok(Some(Self {
            block,
            chunks,
            size: total_blocks * block,
        }))
    }

    fn read_at(
        &self,
        dev: &mut dyn BlockDevice,
        mut offset: u64,
        mut buf: &mut [u8],
    ) -> Result<()> {
        while !buf.is_empty() {
            let blk = offset / self.block;
            let i = self.chunks.partition_point(|c| c.0 <= blk);
            let (Some(&(start, kind)), Some(&(next, _))) = (
                i.checked_sub(1).and_then(|i| self.chunks.get(i)),
                self.chunks.get(i),
            ) else {
                return Err(invalid("read past the end of the sparse image"));
            };
            let end = next * self.block;
            let n = (end - offset).min(buf.len() as u64) as usize;
            let (part, rest) = buf.split_at_mut(n);
            match kind {
                ChunkKind::Raw(file) => dev.read_at(file + (offset - start * self.block), part)?,
                ChunkKind::Fill(v) => {
                    // Blocks are a multiple of 4 bytes, so the pattern phase
                    // depends only on the offset.
                    for (k, b) in part.iter_mut().enumerate() {
                        *b = v[((offset + k as u64) % 4) as usize];
                    }
                }
                ChunkKind::Skip => part.fill(0),
            }
            offset += n as u64;
            buf = rest;
        }
        Ok(())
    }
}

/// One physical device, un-sparsed on the fly.
struct Phys {
    dev: Box<dyn BlockDevice>,
    sparse: Option<SparseIndex>,
    size: u64,
}

impl Phys {
    fn new(mut dev: Box<dyn BlockDevice>) -> Result<Self> {
        let sparse = SparseIndex::parse(dev.as_mut())?;
        let size = sparse.as_ref().map_or(dev.total_size(), |s| s.size);
        Ok(Self { dev, sparse, size })
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let (len, size) = (buf.len() as u64, self.size);
        if offset.checked_add(len).is_none_or(|e| e > size) {
            return Err(Error::OutOfBounds { offset, len, size });
        }
        match &self.sparse {
            Some(s) => s.read_at(self.dev.as_mut(), offset, buf),
            None => self.dev.read_at(offset, buf),
        }
    }
}

type Shared = Arc<Mutex<Phys>>;

fn lock(dev: &Shared) -> Result<std::sync::MutexGuard<'_, Phys>> {
    dev.lock()
        .map_err(|_| Error::InvalidArgument("android-super: device lock poisoned".into()))
}

// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

/// The geometry block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    /// Bytes reserved for each metadata copy.
    pub metadata_max_size: u32,
    /// Number of metadata slots; each has a primary and a backup copy.
    pub metadata_slot_count: u32,
    pub logical_block_size: u32,
    /// Whether the primary geometry block was invalid and the backup used.
    pub from_backup: bool,
}

/// Target of an extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentTarget {
    /// `dm-linear`: sectors on block device `device`, from `physical_sector`.
    Linear { device: u32, physical_sector: u64 },
    /// `dm-zero`: reads as zeroes.
    Zero,
}

/// One extent table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub num_sectors: u64,
    pub target: ExtentTarget,
}

/// One partition table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    pub name: String,
    /// `ATTR_*` bits.
    pub attributes: u32,
    pub first_extent_index: u32,
    pub num_extents: u32,
    pub group_index: u32,
    /// Sum of the extents, in bytes.
    pub size: u64,
}

/// One partition group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub flags: u32,
    /// Byte budget of the group; 0 means unlimited.
    pub maximum_size: u64,
}

/// One block device the extents may target; the first holds the metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDeviceInfo {
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub size: u64,
    pub partition_name: String,
    pub flags: u32,
}

/// A validated metadata copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub major_version: u16,
    pub minor_version: u16,
    pub header_size: u32,
    /// `HEADER_FLAG_*` bits (0 before 1.2).
    pub flags: u32,
    pub partitions: Vec<Partition>,
    pub extents: Vec<Extent>,
    pub groups: Vec<Group>,
    pub block_devices: Vec<BlockDeviceInfo>,
}

impl Metadata {
    /// Whether the header marks a Virtual A/B device.
    pub fn is_virtual_ab(&self) -> bool {
        self.flags & HEADER_FLAG_VIRTUAL_AB != 0
    }

    /// Extents of one partition.
    pub fn partition_extents(&self, p: &Partition) -> &[Extent] {
        let start = p.first_extent_index as usize;
        start
            .checked_add(p.num_extents as usize)
            .and_then(|end| self.extents.get(start..end))
            .unwrap_or(&[])
    }
}

/// Which copies of one slot's metadata validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotStatus {
    pub primary_valid: bool,
    pub backup_valid: bool,
    /// Why the primary copy was rejected, when it was.
    pub primary_error: Option<String>,
    /// Why the backup copy was rejected, when it was.
    pub backup_error: Option<String>,
}

/// Inputs the image cannot supply.
#[derive(Default)]
pub struct Options {
    /// Metadata slot to expose; default: the first slot with a valid copy.
    pub slot: Option<u32>,
    /// Further block devices of a retrofit layout, by the partition name in
    /// the block device table (with or without slot suffix). Unnamed devices
    /// (empty name) are matched by position after the first.
    pub devices: Vec<(String, Box<dyn BlockDevice>)>,
}

impl Options {
    /// Choose the metadata slot.
    pub fn slot(mut self, slot: u32) -> Self {
        self.slot = Some(slot);
        self
    }

    /// Add a block device of a retrofit layout.
    pub fn device(mut self, name: impl Into<String>, dev: Box<dyn BlockDevice>) -> Self {
        self.devices.push((name.into(), dev));
        self
    }
}

fn parse_geometry(block: &[u8]) -> Result<(u32, u32, u32)> {
    if le32(block, 0) != GEOMETRY_MAGIC {
        return Err(invalid("bad geometry magic"));
    }
    let struct_size = le32(block, 4) as usize;
    if struct_size < GEOMETRY_STRUCT || struct_size > block.len() {
        return Err(invalid("bad geometry struct size"));
    }
    let body = &block[..struct_size];
    if sha256_with_hole(body, 8)[..] != body[8..40] {
        return Err(invalid("geometry checksum mismatch"));
    }
    let (max, slots, lbs) = (le32(body, 40), le32(body, 44), le32(body, 48));
    if max == 0 || !u64::from(max).is_multiple_of(SECTOR) || max > MAX_METADATA {
        return Err(invalid("bad metadata size in geometry"));
    }
    if slots == 0 || slots > MAX_SLOTS {
        return Err(invalid("bad metadata slot count"));
    }
    if lbs == 0 || !u64::from(lbs).is_multiple_of(SECTOR) {
        return Err(invalid("bad logical block size"));
    }
    Ok((max, slots, lbs))
}

fn read_geometry(dev: &mut Phys) -> Result<Geometry> {
    let mut first = None;
    for (i, off) in [RESERVED, RESERVED + GEOMETRY_SIZE].into_iter().enumerate() {
        let mut block = [0; GEOMETRY_SIZE as usize];
        let parsed = dev
            .read_at(off, &mut block)
            .and_then(|()| parse_geometry(&block));
        match parsed {
            Ok((metadata_max_size, metadata_slot_count, logical_block_size)) => {
                return Ok(Geometry {
                    metadata_max_size,
                    metadata_slot_count,
                    logical_block_size,
                    from_backup: i == 1,
                });
            }
            Err(e) => {
                first.get_or_insert(e);
            }
        }
    }
    Err(first.unwrap_or_else(|| invalid("no geometry")))
}

struct Table<'a> {
    data: &'a [u8],
    count: usize,
    entry: usize,
}

impl<'a> Table<'a> {
    fn new(header: &[u8], off: usize, tables: &'a [u8], min_entry: usize) -> Result<Self> {
        let (start, count, entry) = (
            le32(header, off) as usize,
            le32(header, off + 4) as usize,
            le32(header, off + 8) as usize,
        );
        if count == 0 {
            return Ok(Self {
                data: &[],
                count: 0,
                entry: min_entry,
            });
        }
        if entry < min_entry {
            return Err(invalid("table entry size too small"));
        }
        let data = count
            .checked_mul(entry)
            .and_then(|len| start.checked_add(len))
            .and_then(|end| tables.get(start..end))
            .ok_or_else(|| invalid("table extends past the metadata"))?;
        Ok(Self { data, count, entry })
    }

    fn rows(&self) -> impl Iterator<Item = &'a [u8]> {
        self.data.chunks_exact(self.entry).take(self.count)
    }
}

fn read_metadata(dev: &mut Phys, offset: u64, geo: &Geometry) -> Result<Metadata> {
    let max = geo.metadata_max_size as usize;
    let mut head = [0; HEADER_V1_2];
    dev.read_at(offset, &mut head[..HEADER_V1_0])?;
    if le32(&head, 0) != HEADER_MAGIC {
        return Err(invalid("bad metadata magic"));
    }
    let (major, minor) = (le16(&head, 4), le16(&head, 6));
    if major != MAJOR || minor > MINOR_MAX {
        return Err(Error::Unsupported(format!(
            "android-super: metadata version {major}.{minor}"
        )));
    }
    let header_size = le32(&head, 8) as usize;
    let expect = if minor >= 2 { HEADER_V1_2 } else { HEADER_V1_0 };
    if header_size != expect || header_size > max {
        return Err(invalid("bad metadata header size"));
    }
    if header_size > HEADER_V1_0 {
        dev.read_at(
            offset + HEADER_V1_0 as u64,
            &mut head[HEADER_V1_0..header_size],
        )?;
    }
    let header = &head[..header_size];
    if sha256_with_hole(header, 12)[..] != header[12..44] {
        return Err(invalid("metadata header checksum mismatch"));
    }
    let tables_size = le32(header, 44) as usize;
    if tables_size > max - header_size {
        return Err(invalid("metadata tables exceed the slot"));
    }
    // Bounded by `metadata_max_size`, itself capped and inside the device.
    let mut tables = vec![0; tables_size];
    dev.read_at(offset + header_size as u64, &mut tables)?;
    if Sha256::digest(&tables)[..] != header[48..80] {
        return Err(invalid("metadata tables checksum mismatch"));
    }

    let extents: Vec<Extent> = Table::new(header, 92, &tables, EXTENT_ENTRY)?
        .rows()
        .map(|r| {
            Ok(Extent {
                num_sectors: le64(r, 0),
                target: match le32(r, 8) {
                    0 => ExtentTarget::Linear {
                        physical_sector: le64(r, 12),
                        device: le32(r, 20),
                    },
                    1 => ExtentTarget::Zero,
                    _ => return Err(invalid("unknown extent target type")),
                },
            })
        })
        .collect::<Result<_>>()?;
    let groups: Vec<Group> = Table::new(header, 104, &tables, GROUP_ENTRY)?
        .rows()
        .map(|r| Group {
            name: name36(r, 0),
            flags: le32(r, 36),
            maximum_size: le64(r, 40),
        })
        .collect();
    let block_devices: Vec<BlockDeviceInfo> = Table::new(header, 116, &tables, BLOCK_DEVICE_ENTRY)?
        .rows()
        .map(|r| BlockDeviceInfo {
            first_logical_sector: le64(r, 0),
            alignment: le32(r, 8),
            alignment_offset: le32(r, 12),
            size: le64(r, 16),
            partition_name: name36(r, 24),
            flags: le32(r, 60),
        })
        .collect();
    if block_devices.is_empty() {
        return Err(invalid("metadata has no block device"));
    }
    for e in &extents {
        if let ExtentTarget::Linear { device, .. } = e.target
            && device as usize >= block_devices.len()
        {
            return Err(invalid("extent targets an unknown block device"));
        }
    }
    let mut partitions = Vec::new();
    for r in Table::new(header, 80, &tables, PARTITION_ENTRY)?.rows() {
        let (first, num, group) = (le32(r, 40), le32(r, 44), le32(r, 48));
        let ext = (first as usize)
            .checked_add(num as usize)
            .and_then(|end| extents.get(first as usize..end))
            .ok_or_else(|| invalid("partition extents out of range"))?;
        if group as usize >= groups.len() {
            return Err(invalid("partition group out of range"));
        }
        let size = ext
            .iter()
            .try_fold(0u64, |acc, e| {
                acc.checked_add(e.num_sectors.checked_mul(SECTOR)?)
            })
            .ok_or_else(|| invalid("partition size overflow"))?;
        partitions.push(Partition {
            name: name36(r, 0),
            attributes: le32(r, 36),
            first_extent_index: first,
            num_extents: num,
            group_index: group,
            size,
        });
    }
    Ok(Metadata {
        major_version: major,
        minor_version: minor,
        header_size: header_size as u32,
        flags: if minor >= 2 { le32(header, 128) } else { 0 },
        partitions,
        extents,
        groups,
        block_devices,
    })
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Run {
    /// Byte offset inside the logical device.
    start: u64,
    /// Backing device and byte offset; `None` reads as zeroes.
    source: Option<(Shared, u64)>,
}

/// A logical partition of a `super` image, readable as a block device.
pub struct SuperPartition {
    /// Sorted by `start`.
    runs: Vec<Run>,
    size: u64,
    block_size: u32,
    cursor: u64,
}

impl std::fmt::Debug for SuperPartition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SuperPartition")
            .field("size", &self.size)
            .field("runs", &self.runs.len())
            .finish()
    }
}

impl BlockDevice for SuperPartition {
    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn total_size(&self) -> u64 {
        self.size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        let (len, size) = (buf.len() as u64, self.size);
        if offset.checked_add(len).is_none_or(|e| e > size) {
            return Err(Error::OutOfBounds { offset, len, size });
        }
        while !buf.is_empty() {
            let i = self.runs.partition_point(|r| r.start <= offset);
            let run = i
                .checked_sub(1)
                .and_then(|i| self.runs.get(i))
                .ok_or_else(|| invalid("internal extent map"))?;
            let end = self.runs.get(i).map_or(size, |r| r.start);
            let n = (end - offset).min(buf.len() as u64) as usize;
            let (part, rest) = buf.split_at_mut(n);
            match &run.source {
                Some((dev, base)) => lock(dev)?.read_at(base + (offset - run.start), part)?,
                None => part.fill(0),
            }
            offset += n as u64;
            buf = rest;
        }
        Ok(())
    }
}

impl Read for SuperPartition {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.size.saturating_sub(self.cursor).min(buf.len() as u64) as usize;
        if n != 0 {
            self.read_at(self.cursor, &mut buf[..n])
                .map_err(io::Error::other)?;
            self.cursor += n as u64;
        }
        Ok(n)
    }
}

impl Seek for SuperPartition {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.cursor = match pos {
            SeekFrom::Start(pos) => Some(pos),
            SeekFrom::Current(n) => self.cursor.checked_add_signed(n),
            SeekFrom::End(n) => self.size.checked_add_signed(n),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid seek"))?;
        Ok(self.cursor)
    }
}

impl Write for SuperPartition {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only super partition",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// An opened `super` image.
pub struct Super {
    /// The metadata device first, then the extra devices in the order given.
    devices: Vec<(String, Shared)>,
    geometry: Geometry,
    /// Chosen copy per slot, `None` when both copies are invalid.
    slots: Vec<Option<Metadata>>,
    /// Metadata of `slot`.
    chosen: Metadata,
    status: Vec<SlotStatus>,
    slot: u32,
    raw: SuperPartition,
}

impl std::fmt::Debug for Super {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Super")
            .field("geometry", &self.geometry)
            .field("slot", &self.slot)
            .finish()
    }
}

/// Whether the device (raw or Android sparse) holds a liblp geometry block.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let total = dev.total_size();
    let sparse = match SparseIndex::parse(dev) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    let size = sparse.as_ref().map_or(total, |s| s.size);
    for off in [RESERVED, RESERVED + GEOMETRY_SIZE] {
        if off + GEOMETRY_SIZE > size {
            return Ok(false);
        }
        let mut block = [0; GEOMETRY_SIZE as usize];
        let read = match &sparse {
            Some(s) => s.read_at(dev, off, &mut block),
            None => dev.read_at(off, &mut block),
        };
        if read.is_ok() && parse_geometry(&block).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Open a single-device `super` image (raw or Android sparse).
pub fn open(dev: Box<dyn BlockDevice>) -> Result<Super> {
    open_with(dev, Options::default())
}

/// Open a `super` image with a slot choice and/or the further block devices
/// of a retrofit layout. `dev` is the device holding the metadata.
pub fn open_with(dev: Box<dyn BlockDevice>, options: Options) -> Result<Super> {
    let block_size = dev.block_size();
    let mut first = Phys::new(dev)?;
    let geometry = read_geometry(&mut first)?;
    let max = u64::from(geometry.metadata_max_size);
    let count = u64::from(geometry.metadata_slot_count);
    let base = RESERVED + 2 * GEOMETRY_SIZE;
    let mut slots = Vec::new();
    let mut status = Vec::new();
    for s in 0..count {
        let primary = read_metadata(&mut first, base + s * max, &geometry);
        let backup = read_metadata(&mut first, base + (count + s) * max, &geometry);
        status.push(SlotStatus {
            primary_valid: primary.is_ok(),
            backup_valid: backup.is_ok(),
            primary_error: primary.as_ref().err().map(ToString::to_string),
            backup_error: backup.as_ref().err().map(ToString::to_string),
        });
        slots.push(primary.or(backup).ok());
    }
    let slot = match options.slot {
        Some(s) => s,
        None => slots
            .iter()
            .position(Option::is_some)
            .ok_or_else(|| invalid("no valid metadata copy in any slot"))? as u32,
    };
    let chosen = slots
        .get(slot as usize)
        .and_then(Option::as_ref)
        .cloned()
        .ok_or_else(|| invalid("requested metadata slot has no valid copy"))?;
    let size = first.size;
    let first: Shared = Arc::new(Mutex::new(first));
    let mut devices = vec![(String::new(), first.clone())];
    for (name, dev) in options.devices {
        devices.push((name, Arc::new(Mutex::new(Phys::new(dev)?))));
    }
    Ok(Super {
        devices,
        geometry,
        slots,
        chosen,
        status,
        slot,
        raw: SuperPartition {
            runs: vec![Run {
                start: 0,
                source: Some((first, 0)),
            }],
            size,
            block_size,
            cursor: 0,
        },
    })
}

impl Super {
    /// The geometry block.
    pub fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    /// Validation result of both copies of every slot.
    pub fn slot_status(&self) -> &[SlotStatus] {
        &self.status
    }

    /// The slot [`Super::metadata`] and [`Super::partition`] use.
    pub fn slot(&self) -> u32 {
        self.slot
    }

    /// Metadata of the chosen slot.
    pub fn metadata(&self) -> &Metadata {
        &self.chosen
    }

    /// Metadata of any slot; `None` when neither copy validated.
    pub fn slot_metadata(&self, slot: u32) -> Option<&Metadata> {
        self.slots.get(slot as usize).and_then(Option::as_ref)
    }

    /// Partitions of the chosen slot.
    pub fn partitions(&self) -> &[Partition] {
        &self.metadata().partitions
    }

    /// Open a partition of the chosen slot by name.
    pub fn partition(&self, name: &str) -> Result<SuperPartition> {
        self.partition_in_slot(self.slot, name)
    }

    /// Find the backing device for block device table entry `index`.
    fn device(&self, meta: &Metadata, slot: u32, index: u32) -> Result<Shared> {
        if index == 0 {
            return Ok(self.devices[0].1.clone());
        }
        let info = meta
            .block_devices
            .get(index as usize)
            .ok_or_else(|| invalid("extent targets an unknown block device"))?;
        let suffix = ["_a", "_b", "_c", "_d"].get(slot as usize).copied();
        let by_name = self.devices.iter().skip(1).find(|(n, _)| {
            !n.is_empty()
                && (*n == info.partition_name
                    || suffix.is_some_and(|s| {
                        n.strip_suffix(s) == Some(info.partition_name.as_str())
                            || info.partition_name.strip_suffix(s) == Some(n.as_str())
                    }))
        });
        let by_position = || {
            self.devices
                .get(index as usize)
                .filter(|(n, _)| n.is_empty())
        };
        by_name
            .or_else(by_position)
            .map(|(_, d)| d.clone())
            .ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "android-super: block device {:?} was not supplied (open_with)",
                    info.partition_name
                ))
            })
    }

    /// Open a partition of a specific metadata slot by name.
    pub fn partition_in_slot(&self, slot: u32, name: &str) -> Result<SuperPartition> {
        let meta = self
            .slot_metadata(slot)
            .ok_or_else(|| invalid("metadata slot has no valid copy"))?;
        let part = meta
            .partitions
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| {
                Error::InvalidArgument(format!("android-super: no partition {name:?}"))
            })?;
        let mut runs = Vec::new();
        let mut start = 0u64;
        for e in meta.partition_extents(part) {
            let len = e
                .num_sectors
                .checked_mul(SECTOR)
                .ok_or_else(|| invalid("extent size overflow"))?;
            let source = match e.target {
                ExtentTarget::Zero => None,
                ExtentTarget::Linear {
                    device,
                    physical_sector,
                } => {
                    let dev = self.device(meta, slot, device)?;
                    let base = physical_sector
                        .checked_mul(SECTOR)
                        .ok_or_else(|| invalid("extent offset overflow"))?;
                    let size = lock(&dev)?.size;
                    if base.checked_add(len).is_none_or(|end| end > size) {
                        return Err(invalid("extent extends past its block device"));
                    }
                    Some((dev, base))
                }
            };
            if len > 0 {
                runs.push(Run { start, source });
            }
            start = start
                .checked_add(len)
                .ok_or_else(|| invalid("partition size overflow"))?;
        }
        Ok(SuperPartition {
            runs,
            size: start,
            block_size: self.raw.block_size,
            cursor: 0,
        })
    }
}

impl BlockDevice for Super {
    fn block_size(&self) -> u32 {
        self.raw.block_size
    }

    fn total_size(&self) -> u64 {
        self.raw.size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.raw.read_at(offset, buf)
    }
}

impl Read for Super {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.raw.read(buf)
    }
}

impl Seek for Super {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.raw.seek(pos)
    }
}

impl Write for Super {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.raw.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
