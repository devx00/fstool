//! Read-only VMware virtual disks (VMDK), every variant.
//!
//! * hosted sparse extents (`KDMV`): `monolithicSparse`,
//!   `twoGbMaxExtentSparse`, and `streamOptimized` with deflate-compressed
//!   grains, markers and a footer (compressed grains need the `gzip`
//!   feature);
//! * flat extents: `monolithicFlat`, `twoGbMaxExtentFlat`, ESX `vmfs`;
//! * ESX redo logs: `vmfsSparse` (`COWD`) and `seSparse`;
//! * descriptors embedded in a sparse extent or standing alone, with
//!   `RW`/`RDONLY`/`NOACCESS` extents of type `SPARSE`, `FLAT`, `ZERO`,
//!   `VMFS`, `VMFSSPARSE` and `SESPARSE`;
//! * snapshot chains through `parentFileNameHint`, checked against the
//!   parent's content ID.
//!
//! A `NOACCESS` extent keeps its place in the disk and reads as zeros.
//! Raw device mappings (`fullDevice`, `partitionedDevice`, `vmfsRaw`,
//! `vmfsRawDeviceMap`, `vmfsPassthroughRawDeviceMap`) are refused when
//! opening by path, since they name host devices, not image data.
//!
//! An image that was not closed cleanly is read as it stands. Where the
//! primary grain directory or a grain table is damaged, the redundant
//! copy answers; a compressed stream that lost its directory is indexed
//! by walking its grain markers.
//!
//! # Paths named by a descriptor
//!
//! The descriptor is untrusted. By default an extent or parent is only
//! opened if it is a regular file inside the directory of the descriptor
//! that names it (after resolving symbolic links). A name that points
//! elsewhere (an absolute path, `..`) is looked up by its last component
//! in that directory, which is where a moved image keeps its files.
//! [`VmdkOptions::allow_outside_paths`] follows names as written.
//! Callers that hold the pieces as [`BlockDevice`]s use
//! [`VmdkBackend::open_parts`], which touches no path at all.
//!
//! [`crate::block::imageops::convert_image`] can write a new standalone
//! monolithicSparse image with 64 KiB grains and redundant grain tables.

mod descriptor;
mod sparse;
mod write;

use super::{
    BlockDevice, LockedFile,
    virtual_disk::{Mapping, Reader},
};
use crate::{Error, Result};
use descriptor::{Descriptor, ExtentType, MAX_DESCRIPTOR, NO_PARENT};
use sparse::Sparse;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

pub(super) use write::write;

const SECTOR: u64 = 512;
/// Longest snapshot chain followed by path.
const MAX_CHAIN: u32 = 32;

/// How [`VmdkBackend::open_with`] and [`VmdkBackend::open_parts`] treat
/// what the descriptor asks for.
#[derive(Clone, Debug, Default)]
pub struct VmdkOptions {
    /// Open extents and parents wherever the descriptor points, including
    /// absolute paths, `..` and files that are not regular. Off by
    /// default: only regular files in the descriptor's own directory.
    pub allow_outside_paths: bool,
    /// Accept a parent whose content ID differs from the child's
    /// `parentCID`, i.e. one modified after the snapshot was taken.
    pub ignore_cid_mismatch: bool,
}

/// The pieces of a disk for [`VmdkBackend::open_parts`]: extent files by
/// the name the descriptor gives them, and the opened parent.
#[derive(Default)]
pub struct VmdkParts {
    extents: Vec<(String, Box<dyn BlockDevice>)>,
    parent: Option<VmdkBackend>,
}

impl VmdkParts {
    pub fn new() -> Self {
        Self::default()
    }

    /// The extent the descriptor calls `name`. A name is matched exactly
    /// first, then by its last path component.
    pub fn extent(mut self, name: impl Into<String>, dev: Box<dyn BlockDevice>) -> Self {
        self.extents.push((name.into(), dev));
        self
    }

    /// The disk named by `parentFileNameHint`, already opened.
    pub fn parent(mut self, parent: VmdkBackend) -> Self {
        self.parent = Some(parent);
        self
    }
}

/// Where the files named by a descriptor come from.
trait Source {
    fn extent(&mut self, name: &str) -> Result<Box<dyn BlockDevice>>;
    fn parent(&mut self, hint: Option<&str>) -> Result<VmdkBackend>;
    /// Whether a raw device mapping can be satisfied.
    fn maps_devices(&self) -> bool;
}

fn last_component(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

impl Source for VmdkParts {
    fn extent(&mut self, name: &str) -> Result<Box<dyn BlockDevice>> {
        let found = self
            .extents
            .iter()
            .position(|(n, _)| n == name)
            .or_else(|| {
                self.extents
                    .iter()
                    .position(|(n, _)| last_component(n) == last_component(name))
            });
        match found {
            Some(i) => Ok(self.extents.swap_remove(i).1),
            None => Err(Error::InvalidArgument(format!(
                "VMDK: no device supplied for extent `{name}`"
            ))),
        }
    }

    fn parent(&mut self, hint: Option<&str>) -> Result<VmdkBackend> {
        self.parent.take().ok_or_else(|| {
            Error::InvalidArgument(format!(
                "VMDK: image is a snapshot and needs its parent `{}`",
                hint.unwrap_or_default()
            ))
        })
    }

    fn maps_devices(&self) -> bool {
        true
    }
}

struct Files<'a> {
    dir: PathBuf,
    options: &'a VmdkOptions,
    depth: u32,
}

impl Files<'_> {
    fn resolve(&self, name: &str) -> Result<PathBuf> {
        let io = |e: io::Error| Error::Io(io::Error::new(e.kind(), format!("VMDK: `{name}`: {e}")));
        if self.options.allow_outside_paths {
            let direct = self.dir.join(name);
            return Ok(if direct.exists() {
                direct
            } else {
                self.dir.join(last_component(name))
            });
        }
        let inside = Path::new(name)
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
        let relative = if inside { name } else { last_component(name) };
        if relative.is_empty() || matches!(relative, "." | "..") {
            return Err(Error::InvalidImage(format!(
                "VMDK: descriptor names no file: `{name}`"
            )));
        }
        let real = self.dir.join(relative).canonicalize().map_err(io)?;
        let root = self.dir.canonicalize().map_err(io)?;
        if !real.starts_with(&root) || !real.metadata().map_err(io)?.is_file() {
            return Err(Error::Unsupported(format!(
                "VMDK: `{name}` is not a regular file in the image's directory; \
                 VmdkOptions::allow_outside_paths follows it"
            )));
        }
        Ok(real)
    }
}

impl Source for Files<'_> {
    fn extent(&mut self, name: &str) -> Result<Box<dyn BlockDevice>> {
        Ok(Box::new(whole_file(&self.resolve(name)?)?))
    }

    fn parent(&mut self, hint: Option<&str>) -> Result<VmdkBackend> {
        let hint = hint.ok_or_else(|| {
            Error::InvalidImage("VMDK: parentCID is set but parentFileNameHint is missing".into())
        })?;
        if self.depth >= MAX_CHAIN {
            return Err(Error::InvalidImage(
                "VMDK: snapshot chain is too long or loops".into(),
            ));
        }
        open_path(&self.resolve(hint)?, self.options, self.depth + 1)
    }

    fn maps_devices(&self) -> bool {
        false
    }
}

/// A locked file as a device: every block maps to itself.
struct Whole;

const WHOLE_BLOCK: u64 = 1 << 30;

impl Mapping for Whole {
    fn offset(&mut self, _: &File, block: u64) -> Result<Option<u64>> {
        Ok(block.checked_mul(WHOLE_BLOCK))
    }
}

fn whole_file(path: &Path) -> Result<Reader<Whole>> {
    let file = LockedFile::open(path, true)?;
    Ok(Reader {
        size: file.metadata()?.len(),
        file,
        sector_size: 512,
        block_bytes: WHOLE_BLOCK,
        cursor: 0,
        mapping: Whole,
    })
}

fn open_path(path: &Path, options: &VmdkOptions, depth: u32) -> Result<VmdkBackend> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let mut files = Files {
        dir,
        options,
        depth,
    };
    build(Box::new(whole_file(path)?), &mut files, options)
}

enum Kind {
    Zero,
    Flat {
        dev: Box<dyn BlockDevice>,
        base: u64,
    },
    Sparse(Box<Sparse>),
}

struct Extent {
    /// Guest byte range `start..start + len`.
    start: u64,
    len: u64,
    kind: Kind,
}

/// Read-only logical disk of a VMDK image: its extents, over its parents.
pub struct VmdkBackend {
    extents: Vec<Extent>,
    parent: Option<Box<VmdkBackend>>,
    size: u64,
    cursor: u64,
    cid: u32,
    parent_cid: u32,
    create_type: String,
}

impl std::fmt::Debug for VmdkBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmdkBackend")
            .field("size", &self.size)
            .field("create_type", &self.create_type)
            .field("extents", &self.extents.len())
            .field("parent", &self.parent)
            .finish_non_exhaustive()
    }
}

fn sectors(n: u64) -> Result<u64> {
    n.checked_mul(SECTOR)
        .ok_or_else(|| Error::InvalidImage("VMDK: extent size overflows".into()))
}

/// Whether the first bytes of `dev` are a VMDK: a hosted sparse, COWD or
/// seSparse extent, or a text descriptor.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let mut head = [0u8; 2048];
    let n = dev.total_size().min(head.len() as u64) as usize;
    let Some(head) = head.get_mut(..n) else {
        return Ok(false);
    };
    if n < 16 {
        return Ok(false);
    }
    dev.read_at(0, head)?;
    let version = sparse::le32(head, 4);
    Ok(if head.starts_with(sparse::HOSTED_MAGIC) {
        (1..=3).contains(&version) && n as u64 >= SECTOR
    } else if head.starts_with(sparse::COWD_MAGIC) {
        version == 1
    } else if sparse::le64(head, 0) == sparse::SE_MAGIC {
        sparse::le64(head, 8) == sparse::SE_VERSION
    } else {
        descriptor::looks_like(head)
    })
}

/// Open a disk that is complete in one device: a sparse extent with or
/// without an embedded descriptor. Anything that names further files
/// goes through [`VmdkBackend::open_parts`] or a path.
pub fn open(dev: Box<dyn BlockDevice>) -> Result<VmdkBackend> {
    VmdkBackend::open_parts(dev, VmdkParts::new(), &VmdkOptions::default())
}

impl VmdkBackend {
    /// Identify a VMDK header by content. Opening also validates the
    /// variant and its metadata.
    pub fn probe(path: impl AsRef<Path>) -> Result<bool> {
        Ok(super::virtual_disk::detect(path.as_ref())? == Some(super::imageops::ImageKind::Vmdk))
    }

    /// Open a descriptor or extent file with the default
    /// [`VmdkOptions`]: extents and parents are looked up beside it and
    /// nowhere else. Holds a shared lock on every file for the lifetime
    /// of the disk.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path, &VmdkOptions::default())
    }

    /// [`Self::open_read_only`] with explicit options.
    pub fn open_with(path: impl AsRef<Path>, options: &VmdkOptions) -> Result<Self> {
        open_path(path.as_ref(), options, 0)
    }

    /// Open `image` (a descriptor, or an extent with an embedded one)
    /// taking every other extent and the parent from `parts` instead of
    /// the file system. A parent is itself opened this way first.
    pub fn open_parts(
        image: Box<dyn BlockDevice>,
        mut parts: VmdkParts,
        options: &VmdkOptions,
    ) -> Result<Self> {
        build(image, &mut parts, options)
    }

    /// Content ID, which a child records as its `parentCID`.
    /// `0xffff_ffff` for a bare extent without a descriptor.
    pub fn cid(&self) -> u32 {
        self.cid
    }

    /// The content ID this image expects of its parent, if it has one.
    pub fn parent_cid(&self) -> Option<u32> {
        (self.parent_cid != NO_PARENT).then_some(self.parent_cid)
    }

    /// The descriptor's `createType`; empty for a bare extent.
    pub fn create_type(&self) -> &str {
        &self.create_type
    }
}

fn build(
    mut image: Box<dyn BlockDevice>,
    source: &mut dyn Source,
    options: &VmdkOptions,
) -> Result<VmdkBackend> {
    let len = image.total_size();
    let mut head = [0u8; 16];
    let n = len.min(16) as usize;
    image.read_at(0, head.get_mut(..n).unwrap_or_default())?;
    let bare = |sparse: Sparse| VmdkBackend {
        size: sparse.capacity(),
        extents: vec![Extent {
            start: 0,
            len: sparse.capacity(),
            kind: Kind::Sparse(Box::new(sparse)),
        }],
        parent: None,
        cursor: 0,
        cid: NO_PARENT,
        parent_cid: NO_PARENT,
        create_type: String::new(),
    };
    let is_sparse = head.starts_with(sparse::HOSTED_MAGIC)
        || head.starts_with(sparse::COWD_MAGIC)
        || sparse::le64(&head, 0) == sparse::SE_MAGIC;
    let (descriptor, own) = if is_sparse {
        match Sparse::open(image)? {
            (sparse, None) => return Ok(bare(sparse)),
            (sparse, Some(text)) => (descriptor::parse(&text)?, Some(sparse)),
        }
    } else {
        if len > MAX_DESCRIPTOR {
            return Err(Error::InvalidImage(
                "VMDK: neither a sparse extent nor a descriptor".into(),
            ));
        }
        let mut text = vec![0; len as usize];
        image.read_at(0, &mut text)?;
        if !descriptor::looks_like(&text) {
            return Err(Error::InvalidImage(
                "VMDK: neither a sparse extent nor a descriptor".into(),
            ));
        }
        (descriptor::parse(&text)?, None)
    };
    let mut disk = assemble(&descriptor, own, source)?;
    if descriptor.parent_cid != NO_PARENT {
        let parent = source.parent(descriptor.parent_hint.as_deref())?;
        if parent.cid != descriptor.parent_cid && !options.ignore_cid_mismatch {
            return Err(Error::InvalidImage(format!(
                "VMDK: parent content ID {:08x} is not the {:08x} this snapshot was taken from",
                parent.cid, descriptor.parent_cid
            )));
        }
        disk.parent = Some(Box::new(parent));
    }
    Ok(disk)
}

/// Lay the descriptor's extents end to end. `own` is the sparse extent
/// the descriptor was embedded in: it is the disk's only extent whatever
/// name the descriptor still carries for it.
fn assemble(
    d: &Descriptor,
    mut own: Option<Sparse>,
    source: &mut dyn Source,
) -> Result<VmdkBackend> {
    if d.raw_device() && !source.maps_devices() {
        return Err(Error::Unsupported(format!(
            "VMDK: `{}` maps a raw host device, which holds the data; \
             open that device and pass it through VmdkBackend::open_parts",
            d.create_type
        )));
    }
    let embedded = matches!(d.extents.as_slice(), [e] if e.ty == ExtentType::Sparse);
    let mut extents = Vec::with_capacity(d.extents.len());
    let mut start = 0u64;
    for line in &d.extents {
        let len = sectors(line.sectors)?;
        let kind = match line.ty {
            ExtentType::Zero => Kind::Zero,
            _ if line.no_access => Kind::Zero,
            ExtentType::Sparse => Kind::Sparse(Box::new(match own.take() {
                Some(own) if embedded => own,
                _ => Sparse::open(source.extent(&line.name)?)?.0,
            })),
            ExtentType::Flat | ExtentType::Device => {
                let dev = source.extent(&line.name)?;
                let base = sectors(line.offset)?;
                if base
                    .checked_add(len)
                    .is_none_or(|end| end > dev.total_size())
                {
                    return Err(Error::InvalidImage(format!(
                        "VMDK: flat extent `{}` is shorter than the {} sectors it should hold",
                        line.name, line.sectors
                    )));
                }
                Kind::Flat { dev, base }
            }
        };
        extents.push(Extent { start, len, kind });
        start = start
            .checked_add(len)
            .ok_or_else(|| Error::InvalidImage("VMDK: disk size overflows".into()))?;
    }
    Ok(VmdkBackend {
        extents,
        parent: None,
        size: start,
        cursor: 0,
        cid: d.cid,
        parent_cid: d.parent_cid,
        create_type: d.create_type.clone(),
    })
}

/// Data no extent holds: the parent's, or zeros past its end.
fn inherit(parent: &mut Option<Box<VmdkBackend>>, offset: u64, out: &mut [u8]) -> Result<()> {
    let held = match parent {
        Some(p) => p.size.saturating_sub(offset).min(out.len() as u64) as usize,
        None => 0,
    };
    let (data, zeros) = out.split_at_mut(held);
    if let (Some(p), false) = (parent, data.is_empty()) {
        p.read_at(offset, data)?;
    }
    zeros.fill(0);
    Ok(())
}

impl BlockDevice for VmdkBackend {
    fn block_size(&self) -> u32 {
        512
    }

    fn total_size(&self) -> u64 {
        self.size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        let len = buf.len() as u64;
        if offset.checked_add(len).is_none_or(|end| end > self.size) {
            return Err(Error::OutOfBounds {
                offset,
                len,
                size: self.size,
            });
        }
        let Self {
            extents, parent, ..
        } = self;
        let mut index = extents.partition_point(|e| e.start + e.len <= offset);
        while !buf.is_empty() {
            let extent = extents
                .get_mut(index)
                .ok_or_else(|| Error::InvalidImage("VMDK: read past the last extent".into()))?;
            let within = offset - extent.start;
            let n = (extent.len - within).min(buf.len() as u64) as usize;
            let (mut chunk, rest) = buf.split_at_mut(n);
            buf = rest;
            match &mut extent.kind {
                Kind::Zero => chunk.fill(0),
                Kind::Flat { dev, base } => dev.read_at(*base + within, chunk)?,
                Kind::Sparse(sparse) => {
                    let grain = sparse.grain();
                    let capacity = sparse.capacity();
                    let mut at = within;
                    while !chunk.is_empty() {
                        let in_grain = at % grain;
                        let mut n = (grain - in_grain).min(chunk.len() as u64);
                        // A descriptor may claim more than the extent
                        // header covers; the excess is not in the extent.
                        if at < capacity {
                            n = n.min(capacity - at);
                        }
                        let n = n as usize;
                        let (part, rest) = chunk.split_at_mut(n);
                        if !sparse.read_grain(at / grain, in_grain, part)? {
                            inherit(parent, extent.start + at, part)?;
                        }
                        at += n as u64;
                        chunk = rest;
                    }
                }
            }
            offset += n as u64;
            index += 1;
        }
        Ok(())
    }
}

impl Read for VmdkBackend {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.size.saturating_sub(self.cursor).min(buf.len() as u64) as usize;
        if let Some(buf) = buf.get_mut(..n).filter(|b| !b.is_empty()) {
            self.read_at(self.cursor, buf).map_err(io::Error::other)?;
            self.cursor += n as u64;
        }
        Ok(n)
    }
}

impl Seek for VmdkBackend {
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

impl Write for VmdkBackend {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only virtual disk",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
