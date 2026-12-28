//! Native, read-only EROFS.
//!
//! ```text
//! 1024         superblock (128 bytes + 16-byte extension slots), then the
//!              compression configuration records
//! devt_slotoff 128-byte device slots of a multi-device image
//! meta_blkaddr 32-byte inode slots: NID n lives at meta + 32 * n
//! inode        compact (32) or extended (64) | xattr body | layout body
//! ```
//!
//! The layout body after the xattrs is the inline tail (flat inline), the
//! chunk table (chunk-based), or the map header and cluster index
//! (compressed, see [`zmap`]). A NID with bit 63 set addresses the
//! *metabox*, a (usually compressed) special inode holding more inode
//! slots; the *packed* inode holds file tails and whole small files
//! ("fragments").
//!
//! Symbolic links are never followed. Names that are not UTF-8 are listed
//! lossily.

mod decomp;
mod zmap;

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, XattrPair};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex, PoisonError};

readonly_filesystem!(Erofs, "erofs", xattrs);

const SUPER_OFFSET: u64 = 1024;
const MAGIC: u32 = 0xe0f5_e1e2;
const DIRENT: usize = 12;
const SLOT: u64 = 32;
const DEVICE_SLOT: u64 = 128;
/// Bit 63 of a NID selects the metabox inode's address space.
const NID_METABOX: u64 = 1 << 63;

const COMPAT_SB_CHKSUM: u32 = 0x01;
const COMPAT_SHARED_EA_IN_METABOX: u32 = 0x08;
const COMPAT_PLAIN_XATTR_PFX: u32 = 0x10;

const INCOMPAT_ZERO_PADDING: u32 = 0x01;
const INCOMPAT_COMPR_CFGS: u32 = 0x02;
const INCOMPAT_DEVICE_TABLE: u32 = 0x08;
const INCOMPAT_FRAGMENTS: u32 = 0x20;
const INCOMPAT_48BIT: u32 = 0x80;
const INCOMPAT_METABOX: u32 = 0x100;
const INCOMPAT_ALL: u32 = 0x1ff;

const LAYOUT_FLAT_PLAIN: u8 = 0;
const LAYOUT_COMPRESSED_FULL: u8 = 1;
const LAYOUT_FLAT_INLINE: u8 = 2;
const LAYOUT_COMPRESSED_COMPACT: u8 = 3;
const LAYOUT_CHUNK_BASED: u8 = 4;

const CHUNK_BLKBITS_MASK: u16 = 0x1f;
const CHUNK_INDEXES: u16 = 0x20;
const CHUNK_48BIT: u16 = 0x40;
const CHUNK_ALL: u16 = 0x7f;

/// Nesting limit for special inodes reading through each other (a file
/// tail in the packed inode whose index sits in the metabox, ...).
const MAX_DEPTH: u8 = 4;
/// Decoded extents kept per ordinary file reader.
const FILE_CACHE: usize = 2;
/// Decoded extents kept for the metabox and the packed inode.
const SPECIAL_CACHE: usize = 6;
const MAX_SYMLINK: u64 = 65535;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("erofs: {reason}"))
}

fn le16(buf: &[u8], offset: usize) -> u16 {
    match buf.get(offset..offset + 2) {
        Some(&[a, b]) => u16::from_le_bytes([a, b]),
        _ => 0,
    }
}

fn le32(buf: &[u8], offset: usize) -> u32 {
    match buf.get(offset..offset + 4) {
        Some(&[a, b, c, d]) => u32::from_le_bytes([a, b, c, d]),
        _ => 0,
    }
}

fn le64(buf: &[u8], offset: usize) -> u64 {
    u64::from(le32(buf, offset)) | u64::from(le32(buf, offset + 4)) << 32
}

fn align_up(value: u64, to: u64) -> Result<u64> {
    value
        .checked_next_multiple_of(to)
        .ok_or_else(|| invalid("offset overflow"))
}

/// Cheap detection: the superblock magic and a plausible block size.
/// Foreign or short data is `Ok(false)`.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let mut head = [0; 16];
    if dev.total_size() < SUPER_OFFSET + 128 {
        return Ok(false);
    }
    dev.read_at(SUPER_OFFSET, &mut head)?;
    Ok(le32(&head, 0) == MAGIC && (9..=16).contains(&head[12]))
}

/// What [`Erofs::open_with`] needs that the image cannot supply.
#[derive(Default)]
pub struct OpenOptions {
    /// The blob devices of a multi-device image (`mkfs.erofs --blobdev`),
    /// in device-table order. Leave empty for a single image, including
    /// one whose blobs were appended to the primary device.
    pub extra_devices: Vec<Box<dyn BlockDevice>>,
}

struct Device {
    blocks: u64,
    /// First block of this device in the unified address space.
    uniaddr: u64,
    dev: Option<Mutex<Box<dyn BlockDevice>>>,
}

#[derive(Clone, Copy)]
struct Inode {
    attrs: FileAttrs,
    /// The inode lives in the metabox, and so do its xattrs and body.
    mbox: bool,
    layout: u8,
    /// Offset and length of the inline xattr body.
    xattr_pos: u64,
    xattr_len: u32,
    /// First byte after the inode and its xattrs.
    body: u64,
    /// First data block of a flat inode; `None` for a hole.
    startblk: Option<u64>,
    chunk_format: u16,
}

/// Recently decoded extents of one compressed inode, oldest first: start,
/// length and bytes, or `None` for an extent that failed to decode (so a
/// damaged metabox or packed inode is not decoded again for every inode
/// stored in it).
struct Cache {
    cap: usize,
    slots: Vec<(u64, u64, Option<Vec<u8>>)>,
}

/// An inode prepared for reading data.
struct File {
    inode: Inode,
    z: Option<zmap::ZInode>,
    cache: Mutex<Cache>,
}

impl File {
    fn size(&self) -> u64 {
        self.inode.attrs.size
    }

    /// Copy from a cached extent covering `pos`; the bytes copied.
    fn cached(&self, pos: u64, buf: &mut [u8]) -> Option<Result<usize>> {
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let (la, _, data) = cache
            .slots
            .iter()
            .find(|(la, len, _)| pos >= *la && pos - *la < *len)?;
        let Some(data) = data else {
            return Some(Err(invalid("corrupt or short compressed cluster")));
        };
        let from = data.get((pos - la) as usize..)?;
        let n = from.len().min(buf.len());
        buf.get_mut(..n)?.copy_from_slice(from.get(..n)?);
        Some(Ok(n))
    }

    fn remember(&self, la: u64, len: u64, data: Option<Vec<u8>>) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.slots.len() >= cache.cap {
            cache.slots.remove(0);
        }
        cache.slots.push((la, len, data));
    }
}

/// Where a metadata stream lives.
#[derive(Clone, Copy, PartialEq)]
enum Space {
    Primary,
    Metabox,
    Packed,
}

struct State {
    blkbits: u8,
    blocks: u64,
    inodes: u64,
    root: u64,
    metadata: u64,
    xattrs: u64,
    epoch: u64,
    label: String,
    uuid: [u8; 16],
    compat: u32,
    devices: Vec<Device>,
    device_mask: u16,
    /// Long xattr name prefixes, already joined with their base prefix.
    prefixes: Vec<Option<Vec<u8>>>,
    cfg: decomp::Config,
    metabox: Option<Box<File>>,
    packed: Option<Box<File>>,
}

/// An opened EROFS image. Inodes, directories and file data are decoded
/// on demand.
pub struct Erofs {
    state: Arc<State>,
}

impl Erofs {
    /// Open the filesystem at the beginning of the device or partition.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, OpenOptions::default())
    }

    /// Open a filesystem whose chunk data lives on further devices.
    pub fn open_with(dev: &mut dyn BlockDevice, opts: OpenOptions) -> Result<Self> {
        Ok(Self {
            state: Arc::new(State::open(dev, opts)?),
        })
    }

    /// Volume label, empty if unset.
    pub fn volume_name(&self) -> &str {
        &self.state.label
    }

    /// Filesystem UUID from the superblock.
    pub fn uuid(&self) -> [u8; 16] {
        self.state.uuid
    }

    /// Filesystem block size in bytes.
    pub fn block_size(&self) -> u32 {
        1 << self.state.blkbits
    }

    /// Inode count recorded at image creation.
    pub fn inode_count(&self) -> u64 {
        self.state.inodes
    }

    /// Number of blob devices named by the device table.
    pub fn extra_device_count(&self) -> usize {
        self.state.devices.len()
    }

    /// LZ4 sliding-window limit recorded by mkfs (0 when unset, meaning
    /// the LZ4 default of 64 KiB).
    pub fn lz4_max_distance(&self) -> u16 {
        self.state.cfg.lz4_max_distance
    }

    fn stats(&self) -> crate::fs::StatFs {
        let st = &self.state;
        crate::fs::StatFs {
            block_size: 1 << st.blkbits,
            blocks: st
                .devices
                .iter()
                .fold(st.blocks, |n, d| n.saturating_add(d.blocks)),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: st.inodes,
            inodes_free: 0,
            name_max: 255,
        }
    }

    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Inode> {
        self.state.lookup(dev, path)
    }

    /// List children and their metadata. Symbolic links are not followed.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let st = &*self.state;
        let dir = st.lookup(dev, path)?;
        let mut entries = Vec::new();
        st.visit_dir(dev, dir, |dev, name, nid| {
            let a = st.inode(dev, nid, 0)?.attrs;
            entries.push(DirEntry {
                name: String::from_utf8_lossy(name).into_owned(),
                kind: a.kind,
                inode: a.inode,
                size: if a.kind == EntryKind::Regular {
                    a.size
                } else {
                    0
                },
            });
            Ok(true)
        })?;
        Ok(entries)
    }

    /// Open a streaming, seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let inode = self.state.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "erofs: expected a regular file".into(),
            ));
        }
        let file = self.state.file(dev, inode, FILE_CACHE, 0)?;
        Ok(FileReader {
            state: Arc::clone(&self.state),
            dev,
            file,
            pos: 0,
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let st = &*self.state;
        let inode = st.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "erofs: expected a symbolic link".into(),
            ));
        }
        if inode.attrs.size == 0 || inode.attrs.size > MAX_SYMLINK {
            return Err(invalid("invalid symbolic link length"));
        }
        let file = st.file(dev, inode, 1, 0)?;
        let mut buf = vec![0; inode.attrs.size as usize];
        st.read_file(dev, &file, 0, &mut buf, 0)?;
        if buf.contains(&0) {
            return Err(invalid("NUL in symbolic link"));
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    /// Extended attributes of `path`: inline ones first, then shared ones.
    /// Long name prefixes are expanded.
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let st = &*self.state;
        let inode = st.lookup(dev, path)?;
        st.xattrs(dev, &inode)
    }
}

impl State {
    fn open(dev: &mut dyn BlockDevice, opts: OpenOptions) -> Result<Self> {
        let mut sb = [0; 144];
        if dev.total_size() < SUPER_OFFSET + 128 {
            return Err(invalid("truncated superblock"));
        }
        dev.read_at(SUPER_OFFSET, &mut sb[..128])?;
        if le32(&sb, 0) != MAGIC || !(9..=16).contains(&sb[12]) {
            return Err(invalid("bad magic or invalid block size"));
        }
        let blkbits = sb[12];
        let bs = 1u64 << blkbits;
        let incompat = le32(&sb, 80);
        let compat = le32(&sb, 8);
        let wide = incompat & INCOMPAT_48BIT != 0 && le64(&sb, 112) != 0;
        let mut blocks = u64::from(le32(&sb, 36));
        if wide {
            blocks |= u64::from(le16(&sb, 14)) << 32;
        }
        let span = blocks
            .checked_mul(bs)
            .ok_or_else(|| invalid("block count overflow"))?;
        let sb_size = 128 + 16 * u64::from(sb[13]);
        let sb_len = bs - SUPER_OFFSET % bs;
        if span > dev.total_size() || span < SUPER_OFFSET + sb_len || sb_len < sb_size {
            return Err(invalid("superblock or blocks exceed volume"));
        }
        if compat & COMPAT_SB_CHKSUM != 0 {
            let mut bytes = vec![0; sb_len as usize];
            dev.read_at(SUPER_OFFSET, &mut bytes)?;
            bytes[4..8].fill(0);
            // EROFS stores the raw Castagnoli state before final inversion.
            if !crate::crc::crc32c(&bytes) != le32(&sb, 4) {
                return Err(invalid("superblock checksum mismatch"));
            }
        }
        if incompat & !INCOMPAT_ALL != 0 || sb[90] != 0 {
            return Err(Error::Unsupported(format!(
                "erofs: incompatible features {incompat:#x} or custom directory blocks"
            )));
        }
        if sb_size >= 144 {
            dev.read_at(SUPER_OFFSET + 128, &mut sb[128..])?;
        }
        let label = sb[64..80].split(|&b| b == 0).next().unwrap_or_default();
        let mut uuid = [0; 16];
        uuid.copy_from_slice(&sb[48..64]);
        let mut fs = Self {
            blkbits,
            blocks,
            inodes: le64(&sb, 16),
            root: if wide {
                le64(&sb, 112)
            } else {
                u64::from(le16(&sb, 14))
            },
            metadata: u64::from(le32(&sb, 40)) * bs,
            xattrs: u64::from(le32(&sb, 44)) * bs,
            epoch: le64(&sb, 24),
            label: String::from_utf8_lossy(label).into_owned(),
            uuid,
            compat,
            devices: Vec::new(),
            device_mask: 0,
            prefixes: Vec::new(),
            cfg: decomp::Config {
                zero_padding: incompat & INCOMPAT_ZERO_PADDING != 0,
                ..decomp::Config::default()
            },
            metabox: None,
            packed: None,
        };
        fs.load_devices(dev, &sb, incompat, opts)?;
        fs.load_compression(dev, &sb, incompat, sb_size)?;
        if incompat & INCOMPAT_METABOX != 0 {
            let nid = le64(&sb, 128);
            if sb_size < 144 || nid & NID_METABOX != 0 {
                return Err(invalid("invalid metabox inode"));
            }
            fs.metabox = Some(fs.special(dev, nid)?);
        }
        let packed_nid = le64(&sb, 96);
        if incompat & INCOMPAT_FRAGMENTS != 0 && packed_nid != 0 {
            fs.packed = Some(fs.special(dev, packed_nid)?);
        }
        fs.load_prefixes(dev, usize::from(sb[91]), u64::from(le32(&sb, 92)) << 2)?;
        if fs.inodes == 0 || fs.inode(dev, fs.root, 0)?.attrs.kind != EntryKind::Dir {
            return Err(invalid("missing root directory"));
        }
        Ok(fs)
    }

    fn special(&self, dev: &mut dyn BlockDevice, nid: u64) -> Result<Box<File>> {
        let inode = self.inode(dev, nid, 0)?;
        if inode.attrs.kind != EntryKind::Regular {
            return Err(invalid("special inode is not a regular file"));
        }
        Ok(Box::new(self.file(dev, inode, SPECIAL_CACHE, 0)?))
    }

    fn load_devices(
        &mut self,
        dev: &mut dyn BlockDevice,
        sb: &[u8],
        incompat: u32,
        opts: OpenOptions,
    ) -> Result<()> {
        let count = if incompat & INCOMPAT_DEVICE_TABLE != 0 {
            le16(sb, 86)
        } else {
            0
        };
        let given = opts.extra_devices;
        if !given.is_empty() && given.len() != usize::from(count) {
            return Err(Error::InvalidArgument(format!(
                "erofs: {} extra devices given, the image names {count}",
                given.len()
            )));
        }
        let wide = incompat & INCOMPAT_48BIT != 0;
        let mut pos = u64::from(le16(sb, 88)) * DEVICE_SLOT;
        let mut given = given.into_iter();
        for _ in 0..count {
            let mut slot = [0; DEVICE_SLOT as usize];
            self.read_primary(dev, pos, &mut slot)?;
            let high = |at| if wide { u64::from(le16(&slot, at)) } else { 0 };
            self.devices.push(Device {
                blocks: u64::from(le32(&slot, 64)) | high(72) << 32,
                uniaddr: u64::from(le32(&slot, 68)) | high(74) << 32,
                dev: given.next().map(Mutex::new),
            });
            pos += DEVICE_SLOT;
        }
        self.device_mask = ((u32::from(count) + 1).next_power_of_two() - 1) as u16;
        Ok(())
    }

    /// One length-prefixed metadata record at `*pos`, which is advanced.
    fn record(
        &self,
        dev: &mut dyn BlockDevice,
        space: Space,
        pos: &mut u64,
        max: usize,
    ) -> Result<Vec<u8>> {
        let at = align_up(*pos, 4)?;
        let mut len = [0; 2];
        self.read_space(dev, space, at, &mut len)?;
        let len = match u16::from_le_bytes(len) {
            0 => 1 << 16,
            n => usize::from(n),
        };
        let mut data = vec![0; len.min(max)];
        self.read_space(dev, space, at + 2, &mut data)?;
        *pos = at + 2 + len as u64;
        Ok(data)
    }

    fn load_compression(
        &mut self,
        dev: &mut dyn BlockDevice,
        sb: &[u8],
        incompat: u32,
        sb_size: u64,
    ) -> Result<()> {
        if incompat & INCOMPAT_COMPR_CFGS == 0 {
            self.cfg.lz4_max_distance = le16(sb, 84);
            return Ok(());
        }
        let algs = le16(sb, 84);
        if algs & !0xf != 0 {
            return Err(Error::Unsupported(format!(
                "erofs: unknown compression algorithms {algs:#x}"
            )));
        }
        let mut pos = SUPER_OFFSET + sb_size;
        for alg in (0..4).filter(|a| algs >> a & 1 != 0) {
            let data = self.record(dev, Space::Primary, &mut pos, 16)?;
            let bad = match alg {
                0 => {
                    self.cfg.lz4_max_distance = le16(&data, 0);
                    data.len() < 14
                }
                1 => {
                    self.cfg.lzma_dict = le32(&data, 0);
                    data.len() < 14
                        || le16(&data, 4) != 0
                        || !(4096..=decomp::LZMA_MAX_DICT).contains(&self.cfg.lzma_dict)
                }
                2 => data.len() < 6 || data[0] > 15,
                _ => data.len() < 6 || data[0] != 0 || data[1] > 10,
            };
            if bad {
                return Err(Error::Unsupported(format!(
                    "erofs: unsupported configuration of compression algorithm {alg}"
                )));
            }
        }
        Ok(())
    }

    fn load_prefixes(&mut self, dev: &mut dyn BlockDevice, count: usize, start: u64) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        let space = if self.compat & COMPAT_PLAIN_XATTR_PFX != 0 {
            Space::Primary
        } else if self.metabox.is_some() {
            Space::Metabox
        } else if self.packed.is_some() {
            Space::Packed
        } else {
            Space::Primary
        };
        let mut pos = start;
        let mut prefixes = Vec::with_capacity(count);
        for _ in 0..count {
            let data = self.record(dev, space, &mut pos, 257)?;
            let (&base, infix) = data
                .split_first()
                .filter(|_| data.len() <= 256)
                .ok_or_else(|| invalid("invalid long xattr name prefix"))?;
            prefixes.push(short_prefix(base).map(|p| [p.as_bytes(), infix].concat()));
        }
        self.prefixes = prefixes;
        Ok(())
    }

    fn block_size(&self) -> u64 {
        1 << self.blkbits
    }

    fn read_primary(&self, dev: &mut dyn BlockDevice, off: u64, buf: &mut [u8]) -> Result<()> {
        let end = self.blocks << self.blkbits;
        if off > end || buf.len() as u64 > end - off {
            return Err(invalid("inode or data range extends outside filesystem"));
        }
        dev.read_at(off, buf)
    }

    /// Length of a metadata address space.
    fn space_len(&self, space: Space) -> u64 {
        match space {
            Space::Primary => self.blocks << self.blkbits,
            Space::Metabox => self.metabox.as_ref().map_or(0, |f| f.size()),
            Space::Packed => self.packed.as_ref().map_or(0, |f| f.size()),
        }
    }

    fn read_space(
        &self,
        dev: &mut dyn BlockDevice,
        space: Space,
        pos: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        self.read_space_at(dev, space, pos, buf, 0)
    }

    fn read_space_at(
        &self,
        dev: &mut dyn BlockDevice,
        space: Space,
        pos: u64,
        buf: &mut [u8],
        depth: u8,
    ) -> Result<()> {
        let file = match space {
            Space::Primary => return self.read_primary(dev, pos, buf),
            Space::Metabox => self.metabox.as_deref(),
            Space::Packed => self.packed.as_deref(),
        }
        .ok_or_else(|| invalid("missing metabox or packed inode"))?;
        if pos > file.size() || buf.len() as u64 > file.size() - pos {
            return Err(invalid("metadata outside its special inode"));
        }
        self.read_file(dev, file, pos, buf, depth.saturating_add(1))
    }

    /// Read inode-relative metadata: from the metabox for a metabox inode.
    fn read_meta(
        &self,
        dev: &mut dyn BlockDevice,
        mbox: bool,
        pos: u64,
        buf: &mut [u8],
        depth: u8,
    ) -> Result<()> {
        let space = if mbox { Space::Metabox } else { Space::Primary };
        self.read_space_at(dev, space, pos, buf, depth)
    }

    fn meta_space(mbox: bool) -> Space {
        if mbox { Space::Metabox } else { Space::Primary }
    }

    /// Read file data at byte address `pa` of device `id` (0 is the
    /// primary device or, for an address past it, the blob device mapped
    /// there in the unified address space).
    fn read_data(&self, dev: &mut dyn BlockDevice, id: u16, pa: u64, buf: &mut [u8]) -> Result<()> {
        let outside = || invalid("data range extends outside its device");
        let bytes = |blocks: u64| blocks.checked_mul(self.block_size()).ok_or_else(outside);
        let (slot, off) = if id == 0 {
            let blk = pa >> self.blkbits;
            let found = self.devices.iter().find(|d| {
                d.uniaddr != 0 && d.dev.is_some() && blk >= d.uniaddr && blk - d.uniaddr < d.blocks
            });
            match found {
                Some(d) => (d, pa - bytes(d.uniaddr)?),
                None => return dev.read_at(pa, buf).map_err(|_| outside()),
            }
        } else {
            let d = self
                .devices
                .get(usize::from(id) - 1)
                .ok_or_else(|| invalid("chunk names a missing device"))?;
            (d, pa)
        };
        let size = bytes(slot.blocks)?;
        if off > size || buf.len() as u64 > size - off {
            return Err(outside());
        }
        match &slot.dev {
            Some(blob) => {
                let mut blob = blob.lock().unwrap_or_else(PoisonError::into_inner);
                blob.read_at(off, buf).map_err(|_| outside())
            }
            None => {
                // Without the blob itself, its data can only be read when
                // it was appended to the primary device at its unified
                // address.
                let at = bytes(slot.uniaddr)?.checked_add(off).ok_or_else(outside)?;
                let end = at.checked_add(buf.len() as u64).ok_or_else(outside)?;
                if slot.uniaddr == 0 || end > dev.total_size() {
                    return Err(Error::Unsupported(format!(
                        "erofs: data lives on extra device {id}; pass it through open_with"
                    )));
                }
                dev.read_at(at, buf).map_err(|_| outside())
            }
        }
    }

    fn inode(&self, dev: &mut dyn BlockDevice, nid: u64, depth: u8) -> Result<Inode> {
        let mbox = nid & NID_METABOX != 0;
        let off = (nid & !NID_METABOX)
            .checked_mul(SLOT)
            .and_then(|x| x.checked_add(if mbox { 0 } else { self.metadata }))
            .ok_or_else(|| invalid("inode offset overflow"))?;
        let mut buf = [0; 64];
        self.read_meta(dev, mbox, off, &mut buf[..32], depth)?;
        let format = le16(&buf, 0);
        let layout = ((format >> 1) & 7) as u8;
        if format & !0x1f != 0 || layout > LAYOUT_CHUNK_BASED {
            return Err(Error::Unsupported(format!(
                "erofs: inode {nid} uses unsupported layout {layout} or flags {format:#x}"
            )));
        }
        let mode = le16(&buf, 4);
        let kind = match mode & 0o170000 {
            0o100000 => EntryKind::Regular,
            0o040000 => EntryKind::Dir,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => return Err(invalid("invalid inode mode")),
        };
        let extended = format & 1 != 0;
        // In a compact non-directory inode the flag frees the link count
        // field for the high address bits.
        let single = !extended && kind != EntryKind::Dir && format & 16 != 0;
        let (size, uid, gid, mtime, nlink) = if extended {
            self.read_meta(dev, mbox, off + 32, &mut buf[32..], depth)?;
            (
                le64(&buf, 8),
                le32(&buf, 24),
                le32(&buf, 28),
                le64(&buf, 32),
                le32(&buf, 44),
            )
        } else {
            (
                u64::from(le32(&buf, 8)),
                u32::from(le16(&buf, 24)),
                u32::from(le16(&buf, 26)),
                self.epoch.saturating_add(u64::from(le32(&buf, 12))),
                if single { 1 } else { u32::from(le16(&buf, 6)) },
            )
        };
        if size > i64::MAX as u64 || (kind == EntryKind::Dir && size < 13) {
            return Err(invalid("invalid inode length"));
        }
        let high = if extended || single {
            u64::from(le16(&buf, 6))
        } else {
            0
        };
        let mask = if extended || single {
            (1u64 << 48) - 1
        } else {
            u64::from(u32::MAX)
        };
        let raw = le32(&buf, 16);
        let addr = u64::from(raw) | high << 32;
        let xattrs = u32::from(le16(&buf, 2));
        let xattr_len = if xattrs == 0 { 0 } else { 8 + 4 * xattrs };
        let xattr_pos = off + if extended { 64 } else { 32 };
        let body = xattr_pos + u64::from(xattr_len);
        let device = matches!(kind, EntryKind::Char | EntryKind::Block);
        let special = device || matches!(kind, EntryKind::Fifo | EntryKind::Socket);
        let compressed = matches!(layout, LAYOUT_COMPRESSED_FULL | LAYOUT_COMPRESSED_COMPACT);
        let hole = layout == LAYOUT_FLAT_PLAIN && addr & mask == mask;
        let chunk_format = if layout == LAYOUT_CHUNK_BASED {
            raw as u16
        } else {
            0
        };
        if chunk_format & !CHUNK_ALL != 0 {
            return Err(Error::Unsupported(format!(
                "erofs: inode {nid} uses unknown chunk format {chunk_format:#x}"
            )));
        }
        if layout == LAYOUT_FLAT_INLINE
            && size != 0
            && body % self.block_size() + (size - 1) % self.block_size() + 1 > self.block_size()
        {
            return Err(invalid("inline data crosses a block boundary"));
        }
        let mtime = mtime.min(u64::from(u32::MAX)) as u32;
        let attrs = FileAttrs {
            kind,
            mode: mode & 0o7777,
            uid,
            gid,
            size,
            blocks: if special || size == 0 {
                0
            } else if compressed {
                addr.saturating_mul(self.block_size() / 512)
            } else if hole {
                0
            } else {
                size.div_ceil(512)
            },
            nlink,
            mtime,
            atime: mtime,
            ctime: mtime,
            rdev: if device { raw } else { 0 },
            inode: le32(&buf, 20),
        };
        Ok(Inode {
            attrs,
            mbox,
            layout,
            xattr_pos,
            xattr_len,
            body,
            startblk: (!hole && !special).then_some(addr),
            chunk_format,
        })
    }

    fn file(
        &self,
        dev: &mut dyn BlockDevice,
        inode: Inode,
        cache: usize,
        depth: u8,
    ) -> Result<File> {
        let compressed = matches!(
            inode.layout,
            LAYOUT_COMPRESSED_FULL | LAYOUT_COMPRESSED_COMPACT
        );
        let z = if compressed && inode.attrs.size != 0 {
            Some(zmap::init(self, dev, &inode, depth)?)
        } else {
            None
        };
        Ok(File {
            inode,
            z,
            cache: Mutex::new(Cache {
                cap: cache,
                slots: Vec::new(),
            }),
        })
    }

    /// Read `buf.len()` bytes at `pos`; the range must lie inside the file.
    fn read_file(
        &self,
        dev: &mut dyn BlockDevice,
        file: &File,
        pos: u64,
        buf: &mut [u8],
        depth: u8,
    ) -> Result<()> {
        let size = file.size();
        if pos > size || buf.len() as u64 > size - pos {
            return Err(invalid("read exceeds inode length"));
        }
        if depth > MAX_DEPTH {
            return Err(invalid("special inodes refer to each other"));
        }
        if buf.is_empty() {
            return Ok(());
        }
        match (&file.z, file.inode.layout) {
            (Some(z), _) => self.read_compressed(dev, file, z, pos, buf, depth),
            (None, LAYOUT_CHUNK_BASED) => self.read_chunks(dev, &file.inode, pos, buf, depth),
            (None, LAYOUT_FLAT_PLAIN | LAYOUT_FLAT_INLINE) => {
                self.read_flat(dev, &file.inode, pos, buf, depth)
            }
            _ => Err(invalid("compressed inode without a cluster index")),
        }
    }

    // Whole blocks at a flat physical offset, followed for the inline
    // layout by a final piece stored right after the inode and xattrs.
    fn read_flat(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &Inode,
        pos: u64,
        buf: &mut [u8],
        depth: u8,
    ) -> Result<()> {
        let bs = self.block_size();
        let size = inode.attrs.size;
        let tail_len = if inode.layout == LAYOUT_FLAT_INLINE {
            (size - 1) % bs + 1
        } else {
            0
        };
        let flat_len = size - tail_len;
        let prefix = flat_len.saturating_sub(pos).min(buf.len() as u64) as usize;
        let (head, tail) = buf.split_at_mut(prefix);
        if !head.is_empty() {
            match inode.startblk {
                Some(blk) => {
                    let start = blk
                        .checked_mul(bs)
                        .and_then(|x| x.checked_add(pos))
                        .ok_or_else(|| invalid("data offset overflow"))?;
                    self.read_data(dev, 0, start, head)?;
                }
                None => head.fill(0),
            }
        }
        if !tail.is_empty() {
            let at = inode.body + (pos + prefix as u64 - flat_len);
            self.read_meta(dev, inode.mbox, at, tail, depth)?;
        }
        Ok(())
    }

    // One table entry per chunk after the xattrs: a 4-byte block address,
    // or an 8-byte index carrying the device and 48 address bits.
    fn read_chunks(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &Inode,
        mut pos: u64,
        mut buf: &mut [u8],
        depth: u8,
    ) -> Result<()> {
        let format = inode.chunk_format;
        let chunkbits = u32::from(self.blkbits) + u32::from(format & CHUNK_BLKBITS_MASK);
        if chunkbits > 62 {
            return Err(invalid("invalid chunk size"));
        }
        let unit: u64 = if format & CHUNK_INDEXES != 0 { 8 } else { 4 };
        let table = align_up(inode.body, unit)?;
        while !buf.is_empty() {
            let at = (pos >> chunkbits)
                .checked_mul(unit)
                .and_then(|x| x.checked_add(table))
                .ok_or_else(|| invalid("chunk table overflow"))?;
            let mut entry = [0; 8];
            self.read_meta(dev, inode.mbox, at, &mut entry[..unit as usize], depth)?;
            let (id, blk) = if unit == 4 {
                let blk = le32(&entry, 0);
                (0, (blk != u32::MAX).then_some(u64::from(blk)))
            } else {
                let mask = if format & CHUNK_48BIT != 0 {
                    (1u64 << 48) - 1
                } else {
                    u64::from(u32::MAX)
                };
                let blk = (u64::from(le16(&entry, 0)) << 32 | u64::from(le32(&entry, 4))) & mask;
                (
                    le16(&entry, 2) & self.device_mask,
                    (blk != mask).then_some(blk),
                )
            };
            let within = pos & ((1 << chunkbits) - 1);
            let n = ((1u64 << chunkbits) - within).min(buf.len() as u64) as usize;
            let (now, rest) = std::mem::take(&mut buf).split_at_mut(n);
            match blk {
                Some(blk) => {
                    let pa = blk
                        .checked_mul(self.block_size())
                        .and_then(|x| x.checked_add(within))
                        .ok_or_else(|| invalid("chunk offset overflow"))?;
                    self.read_data(dev, id, pa, now)?;
                }
                None => now.fill(0),
            }
            pos += n as u64;
            buf = rest;
        }
        Ok(())
    }

    fn read_compressed(
        &self,
        dev: &mut dyn BlockDevice,
        file: &File,
        z: &zmap::ZInode,
        mut pos: u64,
        mut buf: &mut [u8],
        depth: u8,
    ) -> Result<()> {
        while !buf.is_empty() {
            if let Some(n) = file.cached(pos, buf) {
                let n = n?;
                pos += n as u64;
                buf = std::mem::take(&mut buf).get_mut(n..).unwrap_or_default();
                continue;
            }
            let ext = zmap::map(self, dev, z, pos, depth)?;
            let within = pos - ext.la;
            let n = (ext.llen - within).min(buf.len() as u64) as usize;
            let (now, rest) = std::mem::take(&mut buf).split_at_mut(n);
            match ext.kind {
                zmap::Kind::Hole => now.fill(0),
                zmap::Kind::Fragment { off } => {
                    let from = off
                        .checked_add(within)
                        .ok_or_else(|| invalid("fragment offset overflow"))?;
                    self.read_space_at(dev, Space::Packed, from, now, depth)?;
                }
                zmap::Kind::Data {
                    pa,
                    plen,
                    inline,
                    alg,
                    partial,
                } => {
                    let mut src = vec![0; plen as usize];
                    if inline {
                        self.read_meta(dev, file.inode.mbox, pa, &mut src, depth)?;
                    } else {
                        self.read_data(dev, 0, pa, &mut src)?;
                    }
                    let layout = decomp::Layout {
                        block_size: self.block_size() as usize,
                        in_offset: (pa % self.block_size()) as usize,
                        la: ext.la,
                        len: ext.llen as usize,
                        partial,
                    };
                    let data = match decomp::decode(&self.cfg, alg, &src, &layout) {
                        Ok(data) => data,
                        Err(e) => {
                            file.remember(ext.la, ext.llen, None);
                            return Err(e);
                        }
                    };
                    let from = data
                        .get(within as usize..within as usize + n)
                        .ok_or_else(|| invalid("short decoded extent"))?;
                    now.copy_from_slice(from);
                    file.remember(ext.la, ext.llen, Some(data));
                }
            }
            pos += n as u64;
            buf = rest;
        }
        Ok(())
    }

    /// Read directory block `index` into `block`.
    fn dir_block<'b>(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &File,
        index: u64,
        block: &'b mut [u8],
    ) -> Result<DirBlock<'b>> {
        let pos = index * self.block_size();
        let n = (dir.size() - pos).min(self.block_size()) as usize;
        let buf = block
            .get_mut(..n)
            .ok_or_else(|| invalid("short directory block"))?;
        self.read_file(dev, dir, pos, buf, 0)?;
        DirBlock::parse(buf)
    }

    fn dir_file(&self, dev: &mut dyn BlockDevice, dir: Inode) -> Result<File> {
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("erofs: expected directory".into()));
        }
        self.file(dev, dir, FILE_CACHE, 0)
    }

    fn visit_dir(
        &self,
        dev: &mut dyn BlockDevice,
        dir: Inode,
        mut visit: impl FnMut(&mut dyn BlockDevice, &[u8], u64) -> Result<bool>,
    ) -> Result<()> {
        let file = self.dir_file(dev, dir)?;
        let mut block = vec![0; self.block_size() as usize];
        for index in 0..file.size().div_ceil(self.block_size()) {
            let entries = self.dir_block(dev, &file, index, &mut block)?;
            for i in 0..entries.count {
                let (name, nid) = entries.entry(i)?;
                if !matches!(name, b"." | b"..") && !visit(dev, name, nid)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// The NID of `name` in `dir`. Entries are sorted bytewise across the
    /// whole directory, so both the block and the entry are bisected.
    fn find(&self, dev: &mut dyn BlockDevice, dir: Inode, name: &str) -> Result<Option<u64>> {
        if name.contains(char::REPLACEMENT_CHARACTER) {
            // Possibly the lossy form of a name that is not UTF-8.
            let mut found = None;
            self.visit_dir(dev, dir, |_, raw, nid| {
                if String::from_utf8_lossy(raw) == name {
                    found = Some(nid);
                }
                Ok(found.is_none())
            })?;
            return Ok(found);
        }
        let file = self.dir_file(dev, dir)?;
        let mut block = vec![0; self.block_size() as usize];
        let (mut low, mut high) = (0, file.size().div_ceil(self.block_size()));
        while low < high {
            let mid = low + (high - low) / 2;
            let entries = self.dir_block(dev, &file, mid, &mut block)?;
            if name.as_bytes() < entries.entry(0)?.0 {
                high = mid;
                continue;
            }
            let (mut first, mut end) = (0, entries.count);
            while first < end {
                let at = first + (end - first) / 2;
                let (raw, nid) = entries.entry(at)?;
                match raw.cmp(name.as_bytes()) {
                    std::cmp::Ordering::Equal => return Ok(Some(nid)),
                    std::cmp::Ordering::Less => first = at + 1,
                    std::cmp::Ordering::Greater => end = at,
                }
            }
            if first < entries.count {
                return Ok(None);
            }
            low = mid + 1;
        }
        Ok(None)
    }

    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Inode> {
        let mut inode = self.inode(dev, self.root, 0)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if part == ".." {
                return Err(Error::InvalidArgument(
                    "erofs: parent path component".into(),
                ));
            }
            let nid = self
                .find(dev, inode, part)?
                .ok_or_else(|| Error::InvalidArgument(format!("erofs: missing {path:?}")))?;
            inode = self.inode(dev, nid, 0)?;
        }
        Ok(inode)
    }

    fn xattrs(&self, dev: &mut dyn BlockDevice, inode: &Inode) -> Result<Vec<XattrPair>> {
        let mut out = Vec::new();
        if inode.xattr_len < 12 {
            return Ok(out);
        }
        let mut body = vec![0; inode.xattr_len as usize];
        self.read_meta(dev, inode.mbox, inode.xattr_pos, &mut body, 0)?;
        let shared = usize::from(body[4]);
        let mut at = 12 + 4 * shared;
        if at > body.len() {
            return Err(invalid("invalid shared xattr count"));
        }
        while at < body.len() {
            let entry = body.get(at..at + 4).ok_or_else(|| invalid("short xattr"))?;
            let len = 4 + usize::from(entry[0]) + usize::from(le16(entry, 2));
            let data = body
                .get(at + 4..at + len)
                .ok_or_else(|| invalid("xattr crosses the inode's xattr body"))?;
            self.push_xattr(&mut out, entry, data);
            at += len.next_multiple_of(4);
        }
        let space = if self.compat & COMPAT_SHARED_EA_IN_METABOX != 0 {
            Space::Metabox
        } else {
            Space::Primary
        };
        for i in 0..shared {
            let pos = self
                .xattrs
                .checked_add(4 * u64::from(le32(&body, 12 + 4 * i)))
                .ok_or_else(|| invalid("shared xattr offset overflow"))?;
            let mut entry = [0; 4];
            self.read_space(dev, space, pos, &mut entry)?;
            let mut data = vec![0; usize::from(entry[0]) + usize::from(le16(&entry, 2))];
            self.read_space(dev, space, pos + 4, &mut data)?;
            self.push_xattr(&mut out, &entry, &data);
        }
        Ok(out)
    }

    /// Append one decoded xattr. Entries under a name index this reader
    /// (like the kernel) has no namespace for are skipped.
    fn push_xattr(&self, out: &mut Vec<XattrPair>, entry: &[u8], data: &[u8]) {
        let (Some(&name_len), Some(&index)) = (entry.first(), entry.get(1)) else {
            return;
        };
        let Some((name, value)) = data.split_at_checked(usize::from(name_len)) else {
            return;
        };
        let prefix = if index & 0x80 != 0 {
            self.prefixes
                .get(usize::from(index & 0x7f))
                .and_then(|p| p.as_deref())
        } else {
            short_prefix(index).map(str::as_bytes)
        };
        if let Some(prefix) = prefix {
            out.push(XattrPair {
                name: String::from_utf8_lossy(&[prefix, name].concat()).into_owned(),
                value: value.to_vec(),
            });
        }
    }
}

/// One directory block: packed 12-byte records (NID, name offset, file
/// type) followed by the names they point at. The first name offset
/// gives the record count; the last name ends at the block end or at a
/// NUL.
struct DirBlock<'a> {
    buf: &'a [u8],
    count: usize,
}

impl<'a> DirBlock<'a> {
    fn parse(buf: &'a [u8]) -> Result<Self> {
        if buf.len() < DIRENT {
            return Err(invalid("short directory block"));
        }
        let names = usize::from(le16(buf, 8));
        if names == 0 || !names.is_multiple_of(DIRENT) || names >= buf.len() {
            return Err(invalid("invalid directory record count"));
        }
        Ok(Self {
            buf,
            count: names / DIRENT,
        })
    }

    /// Name and NID of record `i`.
    fn entry(&self, i: usize) -> Result<(&'a [u8], u64)> {
        let record = i * DIRENT;
        let start = usize::from(le16(self.buf, record + 8));
        let last = i + 1 == self.count;
        let end = if last {
            self.buf.len()
        } else {
            usize::from(le16(self.buf, record + DIRENT + 8))
        };
        let mut name = self
            .buf
            .get(start..end)
            .filter(|_| start >= self.count * DIRENT && start < end)
            .ok_or_else(|| invalid("invalid directory name offsets"))?;
        if last && let Some(end) = name.iter().position(|b| *b == 0) {
            name = &name[..end];
        }
        if name.is_empty() || name.len() > 255 || name.contains(&0) || name.contains(&b'/') {
            return Err(invalid("invalid directory name"));
        }
        Ok((name, le64(self.buf, record)))
    }
}

fn short_prefix(index: u8) -> Option<&'static str> {
    Some(match index {
        1 => "user.",
        2 => "system.posix_acl_access",
        3 => "system.posix_acl_default",
        4 => "trusted.",
        6 => "security.",
        _ => return None,
    })
}

/// A seekable EROFS file. Flat and chunk-based files are read straight
/// from the device; compressed files are decoded one extent at a time.
pub struct FileReader<'a> {
    state: Arc<State>,
    dev: &'a mut dyn BlockDevice,
    file: File,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.file.size()
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.len().saturating_sub(self.pos).min(buf.len() as u64) as usize;
        if n > 0 {
            self.state
                .read_file(self.dev, &self.file, self.pos, &mut buf[..n], 0)
                .map_err(io::Error::other)?;
            self.pos += n as u64;
        }
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.len()) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "erofs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
