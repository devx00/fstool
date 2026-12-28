//! Read-only Parallels / Virtuozzo (ploop) disk images.
//!
//! Supported:
//!
//! * expanding images with the `WithoutFreeSpace` header (32-bit sector
//!   count, BAT entries are sector offsets) and the `WithouFreSpacExt`
//!   header of format 2.0 (64-bit sector count, BAT entries are cluster
//!   numbers);
//! * plain (preallocated, headerless) images, which only a
//!   `DiskDescriptor.xml` can identify;
//! * `.hdd` bundle directories: `DiskDescriptor.xml` with one or more
//!   storages (split disks), each holding one image per snapshot, and
//!   the snapshot tree that orders those images into delta chains.
//!
//! Entry points:
//!
//! * [`open`] — one expanding image, on its own.
//! * [`open_with`] — one expanding image (a delta) over an explicitly
//!   supplied parent device ([`Options::parent`]), for a chain the
//!   caller resolved.
//! * [`open_bundle`] / [`open_bundle_with`] — a bundle directory; the
//!   current state by default, or a chosen snapshot.
//! * [`open_descriptor`] — a parsed [`Descriptor`] plus a callback that
//!   opens each named image file; for bundles that do not live on the
//!   host file system.
//! * [`open_path`] — any of the above by path: a bundle directory, its
//!   `DiskDescriptor.xml`, an image inside a bundle (opened with its
//!   delta chain, at the state that image belongs to) or a lone image.
//!
//! Image file names in a descriptor are resolved inside the bundle
//! directory only; a name with a directory part is reduced to its last
//! component, so an untrusted descriptor cannot reach other host paths.
//!
//! A cluster that the top image does not allocate reads from the nearest
//! parent that does, or as zeros. Encrypted disks are refused.

use super::{BlockDevice, FileBackend};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

const SECTOR: u64 = 512;
const MAGIC_V1: &[u8; 16] = b"WithoutFreeSpace";
const MAGIC_V2: &[u8; 16] = b"WithouFreSpacExt";
const HEADER: u64 = 64;
const IN_USE: u32 = 0x746F_6E59;
/// Largest cluster accepted, in sectors (1 GiB; the default is 1 MiB).
const MAX_CLUSTER_SECTORS: u64 = 1 << 21;
/// Most storages, images per storage and snapshots accepted.
const MAX_ITEMS: usize = 4096;
/// Largest `DiskDescriptor.xml` read.
const MAX_DESCRIPTOR: u64 = 1 << 20;
/// GUID of the current state in descriptors that do not name a top.
const CURRENT_GUID: &str = "{5fbaabe3-6958-40ff-92a7-860e329aab41}";
const NULL_GUID: &str = "{00000000-0000-0000-0000-000000000000}";
/// File name of the descriptor inside a bundle.
pub const DESCRIPTOR_NAME: &str = "DiskDescriptor.xml";

fn invalid(what: &str) -> Error {
    Error::InvalidImage(format!("Parallels: {what}"))
}

fn le32(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn le64(b: &[u8], off: usize) -> u64 {
    b.get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

/// Header generation of an expanding image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `WithoutFreeSpace`: 32-bit sector count, BAT in sectors.
    V1,
    /// `WithouFreSpacExt` (2.0): 64-bit sector count, BAT in clusters.
    Ext20,
}

/// Header facts of one expanding image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInfo {
    pub format: Format,
    /// Virtual size in bytes.
    pub size: u64,
    /// Cluster size in bytes.
    pub cluster_size: u64,
    /// The image was not closed cleanly (or is open elsewhere).
    pub in_use: bool,
}

/// Whether `dev` starts with an expanding-image header. Plain images
/// have no signature and are never detected.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let mut magic = [0u8; 16];
    Ok(dev.total_size() >= HEADER
        && dev.read_at(0, &mut magic).is_ok()
        && (&magic == MAGIC_V1 || &magic == MAGIC_V2))
}

struct Header {
    info: ImageInfo,
    /// BAT entries that matter.
    entries: u64,
    /// Bytes per BAT unit.
    unit: u64,
}

fn parse_header(dev: &mut dyn BlockDevice) -> Result<Header> {
    let len = dev.total_size();
    let mut h = [0u8; HEADER as usize];
    if len < HEADER {
        return Err(invalid("image is shorter than its header"));
    }
    dev.read_at(0, &mut h)?;
    let format = if h.starts_with(MAGIC_V1) {
        Format::V1
    } else if h.starts_with(MAGIC_V2) {
        Format::Ext20
    } else {
        return Err(invalid("bad signature"));
    };
    if le32(&h, 16) != 2 {
        return Err(Error::Unsupported(format!(
            "Parallels: header version {}",
            le32(&h, 16)
        )));
    }
    let tracks = u64::from(le32(&h, 28));
    if tracks == 0 || tracks > MAX_CLUSTER_SECTORS {
        return Err(invalid("unsupported cluster size"));
    }
    let sectors = match format {
        Format::V1 => le64(&h, 36) & 0xFFFF_FFFF,
        Format::Ext20 => le64(&h, 36),
    };
    let size = sectors
        .checked_mul(SECTOR)
        .ok_or_else(|| invalid("disk size overflows"))?;
    // A short BAT leaves the tail unallocated.
    let entries = sectors.div_ceil(tracks).min(u64::from(le32(&h, 32)));
    if entries * 4 > len - HEADER {
        return Err(invalid("block allocation table lies outside the image"));
    }
    Ok(Header {
        info: ImageInfo {
            format,
            size,
            cluster_size: tracks * SECTOR,
            in_use: le32(&h, 44) == IN_USE,
        },
        entries,
        unit: match format {
            Format::V1 => SECTOR,
            Format::Ext20 => tracks * SECTOR,
        },
    })
}

/// Read the header of an expanding image without opening it.
pub fn inspect(dev: &mut dyn BlockDevice) -> Result<ImageInfo> {
    Ok(parse_header(dev)?.info)
}

/// One image of a delta chain.
enum Map {
    /// Offsets map one to one (a plain image or a caller-supplied parent).
    Plain,
    Expanding {
        bat: Vec<u32>,
        cluster: u64,
        unit: u64,
    },
}

struct Layer {
    dev: Box<dyn BlockDevice>,
    size: u64,
    map: Map,
}

impl Layer {
    fn plain(dev: Box<dyn BlockDevice>) -> Self {
        Self {
            size: dev.total_size(),
            dev,
            map: Map::Plain,
        }
    }

    fn expanding(mut dev: Box<dyn BlockDevice>) -> Result<(Self, ImageInfo)> {
        let Header {
            info,
            entries,
            unit,
        } = parse_header(dev.as_mut())?;
        // `entries * 4` was checked against the device size.
        let mut raw = vec![0u8; (entries * 4) as usize];
        dev.read_at(HEADER, &mut raw)?;
        let layer = Self {
            dev,
            size: info.size,
            map: Map::Expanding {
                bat: raw
                    .chunks_exact(4)
                    .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
                cluster: info.cluster_size,
                unit,
            },
        };
        Ok((layer, info))
    }

    /// Where `offset` lives in this layer (`None`: not stored here) and
    /// for how many bytes, at most `max`, that answer holds.
    fn locate(&self, offset: u64, max: u64) -> (Option<u64>, u64) {
        if offset >= self.size {
            return (None, max);
        }
        let left = (self.size - offset).min(max);
        match &self.map {
            Map::Plain => (Some(offset), left),
            Map::Expanding { bat, cluster, unit } => {
                let in_cluster = offset % cluster;
                let run = (cluster - in_cluster).min(left);
                let entry = usize::try_from(offset / cluster)
                    .ok()
                    .and_then(|i| bat.get(i).copied())
                    .unwrap_or(0);
                match entry {
                    0 => (None, run),
                    // At most 2^32 * 2^30 + 2^30: no overflow.
                    e => (Some(u64::from(e) * unit + in_cluster), run),
                }
            }
        }
    }
}

/// A contiguous part of the disk and its images, newest first.
struct Extent {
    start: u64,
    end: u64,
    layers: Vec<Layer>,
}

/// Read-only guest view of a Parallels disk.
pub struct Parallels {
    extents: Vec<Extent>,
    size: u64,
    sector: u32,
    cursor: u64,
}

impl std::fmt::Debug for Parallels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Parallels")
            .field("size", &self.size)
            .field("storages", &self.extents.len())
            .finish_non_exhaustive()
    }
}

/// Inputs an image cannot supply itself.
#[derive(Default)]
pub struct Options {
    parent: Option<Box<dyn BlockDevice>>,
}

impl Options {
    pub fn new() -> Self {
        Self::default()
    }

    /// What lies below this delta: a device presenting the parent
    /// state's guest-visible bytes (a raw plain image, or an opened
    /// [`Parallels`] that was itself given its own parent). Clusters the
    /// delta does not allocate read from it.
    pub fn parent(mut self, parent: Box<dyn BlockDevice>) -> Self {
        self.parent = Some(parent);
        self
    }
}

/// Open a single expanding image. Unallocated clusters read as zeros.
pub fn open(dev: Box<dyn BlockDevice>) -> Result<Parallels> {
    open_with(dev, Options::default())
}

/// Open an expanding image over the parent in `options`.
pub fn open_with(dev: Box<dyn BlockDevice>, options: Options) -> Result<Parallels> {
    let (top, info) = Layer::expanding(dev)?;
    let mut layers = vec![top];
    layers.extend(options.parent.map(Layer::plain));
    Ok(Parallels {
        extents: vec![Extent {
            start: 0,
            end: info.size,
            layers,
        }],
        size: info.size,
        sector: SECTOR as u32,
        cursor: 0,
    })
}

/// Storage type of an image named by a descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageType {
    /// Expanding image with a header and BAT (`Compressed`).
    Expanding,
    /// Headerless preallocated image (`Plain`). ploop labels every image
    /// of a raw-based disk `Plain`, including its expanding deltas, so
    /// only the base of a chain is read as headerless; an image above it
    /// that carries an expanding header is read as expanding.
    Plain,
}

/// One `<Image>` of a storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    /// Snapshot GUID this image belongs to, braces included.
    pub guid: String,
    pub image_type: ImageType,
    /// File name as written in the descriptor.
    pub file: String,
}

/// One `<Storage>`: a sector range of the disk and its images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Storage {
    /// First sector covered.
    pub start: u64,
    /// One past the last sector covered.
    pub end: u64,
    pub images: Vec<ImageRef>,
}

/// One `<Shot>` of the snapshot tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub guid: String,
    /// Parent state; the null GUID for the base.
    pub parent_guid: String,
}

/// Parsed `DiskDescriptor.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// Disk size in 512-byte sectors.
    pub sectors: u64,
    /// Logical sector size presented to the guest.
    pub sector_size: u32,
    pub storages: Vec<Storage>,
    pub snapshots: Vec<Snapshot>,
    /// `<TopGUID>` when the descriptor has one.
    pub top_guid: Option<String>,
}

fn number(e: Option<&crate::xml::Element>, what: &str) -> Result<u64> {
    e.and_then(|e| e.text().trim().parse::<u64>().ok())
        .ok_or_else(|| invalid(&format!("descriptor lacks a valid {what}")))
}

impl Descriptor {
    /// Parse the bytes of a `DiskDescriptor.xml`.
    pub fn parse(xml: &[u8]) -> Result<Self> {
        let limits = crate::xml::Limits {
            max_input: MAX_DESCRIPTOR as usize,
            ..Default::default()
        };
        let root = crate::xml::parse(xml, limits)?;
        if root.name != "Parallels_disk_image" && root.name != "Virtuozzo_disk_image" {
            return Err(invalid("not a Parallels disk descriptor"));
        }
        let params = root.child("Disk_Parameters");
        if params
            .and_then(|p| p.child("Encryption"))
            .is_some_and(|e| e.elements().next().is_some() || !e.text().trim().is_empty())
        {
            return Err(Error::Unsupported(
                "Parallels: encrypted disks are not supported".into(),
            ));
        }
        let mut storages = Vec::new();
        let data = root
            .child("StorageData")
            .ok_or_else(|| invalid("descriptor lacks StorageData"))?;
        for s in data.children_named("Storage") {
            if storages.len() >= MAX_ITEMS {
                return Err(invalid("too many storages"));
            }
            let start = number(s.child("Start"), "storage start")?;
            let end = number(s.child("End"), "storage end")?;
            if end < start || end.checked_mul(SECTOR).is_none() {
                return Err(invalid("storage range is out of order"));
            }
            let mut images = Vec::new();
            for i in s.children_named("Image") {
                if images.len() >= MAX_ITEMS {
                    return Err(invalid("too many images in a storage"));
                }
                let text = |name: &str| {
                    i.child(name)
                        .map(|e| e.text().trim().to_owned())
                        .filter(|t| !t.is_empty())
                        .ok_or_else(|| invalid(&format!("image lacks {name}")))
                };
                let image_type = match text("Type")?.as_str() {
                    "Compressed" => ImageType::Expanding,
                    "Plain" => ImageType::Plain,
                    other => {
                        return Err(Error::Unsupported(format!(
                            "Parallels: image type {other:?}"
                        )));
                    }
                };
                images.push(ImageRef {
                    guid: text("GUID")?,
                    image_type,
                    file: text("File")?,
                });
            }
            storages.push(Storage { start, end, images });
        }
        if storages.is_empty() {
            return Err(invalid("descriptor has no storage"));
        }
        storages.sort_by_key(|s| s.start);
        if storages.windows(2).any(|w| w[0].end > w[1].start) {
            return Err(invalid("storages overlap"));
        }
        let last_end = storages.last().map_or(0, |s| s.end);
        let sectors = match params.and_then(|p| p.child("Disk_size")) {
            Some(e) => number(Some(e), "disk size")?,
            None => last_end,
        };
        if sectors.checked_mul(SECTOR).is_none() {
            return Err(invalid("disk size overflows"));
        }
        let sector_size = params
            .and_then(|p| p.child("LogicSectorSize"))
            .and_then(|e| e.text().trim().parse::<u32>().ok())
            .filter(|s| s.is_power_of_two() && (512..=65536).contains(s))
            .unwrap_or(SECTOR as u32);
        let mut snapshots = Vec::new();
        let mut top_guid = None;
        if let Some(shots) = root.child("Snapshots") {
            top_guid = shots
                .child("TopGUID")
                .map(|e| e.text().trim().to_owned())
                .filter(|t| !t.is_empty());
            for shot in shots.children_named("Shot") {
                if snapshots.len() >= MAX_ITEMS {
                    return Err(invalid("too many snapshots"));
                }
                let text = |name: &str| {
                    shot.child(name)
                        .map(|e| e.text().trim().to_owned())
                        .unwrap_or_default()
                };
                let guid = text("GUID");
                if guid.is_empty() {
                    return Err(invalid("snapshot without a GUID"));
                }
                snapshots.push(Snapshot {
                    guid,
                    parent_guid: text("ParentGUID"),
                });
            }
        }
        Ok(Self {
            sectors,
            sector_size,
            storages,
            snapshots,
            top_guid,
        })
    }

    /// GUID of the current state: `<TopGUID>`, else the well-known
    /// current-state GUID, else the only snapshot that is nobody's
    /// parent, else the only image GUID.
    pub fn current(&self) -> Result<String> {
        if let Some(top) = &self.top_guid {
            return Ok(top.clone());
        }
        let has = |g: &str| {
            self.snapshots
                .iter()
                .any(|s| s.guid.eq_ignore_ascii_case(g))
                || (self.snapshots.is_empty()
                    && self
                        .storages
                        .iter()
                        .all(|s| s.images.iter().any(|i| i.guid.eq_ignore_ascii_case(g))))
        };
        if has(CURRENT_GUID) {
            return Ok(CURRENT_GUID.to_owned());
        }
        let mut leaves = self.snapshots.iter().filter(|s| {
            !self
                .snapshots
                .iter()
                .any(|o| o.parent_guid.eq_ignore_ascii_case(&s.guid))
        });
        if let (Some(leaf), None) = (leaves.next(), leaves.next()) {
            return Ok(leaf.guid.clone());
        }
        if self.snapshots.is_empty()
            && let Some([only]) = self.storages.first().map(|s| s.images.as_slice())
        {
            return Ok(only.guid.clone());
        }
        Err(invalid(
            "cannot tell the current state; choose a snapshot GUID",
        ))
    }

    /// The states from `guid` down to the base, `guid` first.
    pub fn chain(&self, guid: &str) -> Result<Vec<String>> {
        let mut out = vec![guid.to_owned()];
        let mut at = guid;
        loop {
            let parent = self
                .snapshots
                .iter()
                .find(|s| s.guid.eq_ignore_ascii_case(at))
                .map(|s| s.parent_guid.as_str())
                .unwrap_or("");
            if parent.is_empty() || parent.eq_ignore_ascii_case(NULL_GUID) {
                return Ok(out);
            }
            if out.iter().any(|g| g.eq_ignore_ascii_case(parent)) {
                return Err(invalid("snapshot chain loops"));
            }
            out.push(parent.to_owned());
            at = parent;
        }
    }
}

/// Open the disk described by `descriptor` at state `snapshot` (a GUID
/// with braces; `None` for the current state). `open_file` is called
/// with each image file name exactly as the descriptor spells it and
/// returns that file's bytes as a device.
pub fn open_descriptor(
    descriptor: &Descriptor,
    snapshot: Option<&str>,
    open_file: &mut dyn FnMut(&str) -> Result<Box<dyn BlockDevice>>,
) -> Result<Parallels> {
    let top = match snapshot {
        Some(guid) => guid.to_owned(),
        None => descriptor.current()?,
    };
    let chain = descriptor.chain(&top)?;
    let mut extents = Vec::new();
    for storage in &descriptor.storages {
        let mut layers = Vec::new();
        for (depth, guid) in chain.iter().enumerate() {
            let Some(image) = storage
                .images
                .iter()
                .find(|i| i.guid.eq_ignore_ascii_case(guid))
            else {
                continue;
            };
            let mut dev = open_file(&image.file)?;
            let headerless = image.image_type == ImageType::Plain
                && (depth + 1 == chain.len() || !probe(dev.as_mut())?);
            layers.push(if headerless {
                Layer::plain(dev)
            } else {
                Layer::expanding(dev)?.0
            });
        }
        if layers.is_empty() {
            return Err(invalid(&format!("storage has no image for state {top}")));
        }
        let bytes = |sectors: u64| {
            sectors
                .checked_mul(SECTOR)
                .ok_or_else(|| invalid("storage range overflows"))
        };
        extents.push(Extent {
            start: bytes(storage.start)?,
            end: bytes(storage.end)?,
            layers,
        });
    }
    // `read_at` relies on sorted, disjoint, well-formed extents; a
    // descriptor built by hand may not have them.
    extents.sort_by_key(|e| e.start);
    if extents.iter().any(|e| e.end < e.start) || extents.windows(2).any(|w| w[0].end > w[1].start)
    {
        return Err(invalid("storages overlap"));
    }
    Ok(Parallels {
        extents,
        size: descriptor
            .sectors
            .checked_mul(SECTOR)
            .ok_or_else(|| invalid("disk size overflows"))?,
        sector: descriptor.sector_size,
        cursor: 0,
    })
}

fn read_descriptor(dir: &Path) -> Result<Descriptor> {
    let path = dir.join(DESCRIPTOR_NAME);
    if std::fs::metadata(&path)?.len() > MAX_DESCRIPTOR {
        return Err(invalid("descriptor is too large"));
    }
    Descriptor::parse(&std::fs::read(&path)?)
}

/// Last component of a descriptor file name, `\` and `/` both separating.
fn base_name(file: &str) -> Result<&str> {
    file.rsplit(['/', '\\'])
        .next()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| invalid("descriptor names an unusable image file"))
}

/// Open the current state of the bundle directory `dir`.
pub fn open_bundle(dir: impl AsRef<Path>) -> Result<Parallels> {
    open_bundle_with(dir, None)
}

/// Open the bundle directory `dir` at state `snapshot` (a GUID with
/// braces as listed in [`Descriptor::snapshots`]; `None` for the current
/// state).
pub fn open_bundle_with(dir: impl AsRef<Path>, snapshot: Option<&str>) -> Result<Parallels> {
    let dir = dir.as_ref();
    let descriptor = read_descriptor(dir)?;
    open_descriptor(&descriptor, snapshot, &mut |file| {
        let path = dir.join(base_name(file)?);
        Ok(Box::new(FileBackend::open_read_only(path)?))
    })
}

/// Read the descriptor of the bundle directory `dir`, e.g. to list its
/// snapshots before [`open_bundle_with`].
pub fn bundle_descriptor(dir: impl AsRef<Path>) -> Result<Descriptor> {
    read_descriptor(dir.as_ref())
}

/// Open whatever `path` is: a bundle directory, a `DiskDescriptor.xml`,
/// an image inside a bundle (with its delta chain, at the state the
/// image belongs to) or a lone expanding image.
pub fn open_path(path: impl AsRef<Path>) -> Result<Parallels> {
    let path = path.as_ref();
    if path.is_dir() {
        return open_bundle(path);
    }
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == DESCRIPTOR_NAME {
        return open_bundle(dir);
    }
    if dir.join(DESCRIPTOR_NAME).is_file()
        && let Ok(descriptor) = read_descriptor(dir)
    {
        let guid = descriptor
            .storages
            .iter()
            .flat_map(|s| &s.images)
            .find(|i| base_name(&i.file).is_ok_and(|b| b == name))
            .map(|i| i.guid.clone());
        if let Some(guid) = guid {
            return open_bundle_with(dir, Some(&guid));
        }
    }
    open(Box::new(FileBackend::open_read_only(path)?))
}

impl BlockDevice for Parallels {
    fn block_size(&self) -> u32 {
        self.sector
    }

    fn total_size(&self) -> u64 {
        self.size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        let size = self.size;
        let len = buf.len() as u64;
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(Error::OutOfBounds { offset, len, size });
        }
        while !buf.is_empty() {
            let want = buf.len() as u64;
            // Extents are sorted and do not overlap.
            let at = self.extents.partition_point(|e| e.end <= offset);
            let mut hit = None;
            let mut n = want;
            match self.extents.get(at) {
                Some(extent) if extent.start <= offset => {
                    let local = offset - extent.start;
                    n = n.min(extent.end - offset);
                    for (i, layer) in extent.layers.iter().enumerate() {
                        let (physical, run) = layer.locate(local, n);
                        n = n.min(run);
                        if let Some(physical) = physical {
                            hit = Some((i, physical));
                            break;
                        }
                    }
                }
                // A gap between storages reads as zeros.
                Some(extent) => n = n.min(extent.start - offset),
                None => {}
            }
            if n == 0 {
                return Err(invalid("empty mapping"));
            }
            let (chunk, rest) = buf.split_at_mut(n as usize);
            match hit.and_then(|(i, p)| Some((self.extents.get_mut(at)?.layers.get_mut(i)?, p))) {
                Some((layer, physical)) => layer.dev.read_at(physical, chunk)?,
                None => chunk.fill(0),
            }
            offset += n;
            buf = rest;
        }
        Ok(())
    }
}

impl Read for Parallels {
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

impl Seek for Parallels {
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

impl Write for Parallels {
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
