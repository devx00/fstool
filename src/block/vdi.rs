//! Read-only VirtualBox Disk Image (`.vdi`) files.
//!
//! Supported: header versions 0.x and 1.x (1.0 and 1.1+), dynamic
//! ("normal"), fixed, differencing and undo images, any block size, extra
//! per-block data (`cbBlockExtra`), free and explicit-zero block map
//! entries.
//!
//! A differencing (or undo) image stores only changed blocks and names
//! its parent by UUID (`uuidLinkage` = the parent's creation UUID); the
//! file name of the parent lives in the VirtualBox registry, not in the
//! image. Three ways to supply the parent:
//!
//! * [`open_path`] searches the image's directory and that directory's
//!   parent (VirtualBox keeps differencing images in `Snapshots/` below
//!   the base image) for a VDI whose creation UUID matches, repeating for
//!   each level of the chain.
//! * [`open_with`] with [`Options::parent`]: an already opened [`Vdi`];
//!   its creation UUID is checked against the child's linkage.
//! * [`open_with`] with [`Options::parent_device`]: any block device,
//!   taken on trust.
//!
//! [`inspect`] reports the UUIDs without opening the image.

use super::{BlockDevice, FileBackend};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const SIGNATURE: u32 = 0xBEDA_107F;
const PRE_HEADER: u64 = 72;
/// Size of the version 0 header that follows the pre-header.
const HEADER0: u64 = 348;
const FREE: u32 = 0xFFFF_FFFF;
const ZERO: u32 = 0xFFFF_FFFE;
const MAX_BLOCK: u32 = 1 << 30;
/// Longest differencing chain [`open_path`] follows.
const MAX_CHAIN: usize = 1024;
/// Most directory entries [`open_path`] examines per directory.
const MAX_DIR_ENTRIES: usize = 4096;

fn invalid(what: &str) -> Error {
    Error::InvalidImage(format!("VDI: {what}"))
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

fn uuid(b: &[u8], off: usize) -> [u8; 16] {
    b.get(off..off + 16)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0; 16])
}

/// Image type recorded in the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageType {
    /// Dynamically allocated ("normal").
    Dynamic,
    /// Fully preallocated.
    Fixed,
    /// Undo image of the legacy snapshot scheme; layered like `Differencing`.
    Undo,
    Differencing,
}

/// Header facts of an image, available without its parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// `(major, minor)` header version.
    pub version: (u16, u16),
    pub image_type: ImageType,
    /// Guest-visible size in bytes.
    pub size: u64,
    pub block_size: u32,
    /// Bytes of extra data stored in front of every block.
    pub block_extra: u32,
    /// Creation UUID; what a child's `parent_uuid` refers to.
    pub uuid: [u8; 16],
    /// UUID of the last modification.
    pub modification_uuid: [u8; 16],
    /// `uuidLinkage`: creation UUID of the parent; zero when there is none.
    pub parent_uuid: [u8; 16],
    /// Modification UUID the parent had when this image was created
    /// (zero in version 0 headers, which do not record it).
    pub parent_modification_uuid: [u8; 16],
    /// Image comment, up to the first NUL.
    pub comment: String,
}

impl Info {
    /// Whether reads fall through to a parent image.
    pub fn needs_parent(&self) -> bool {
        matches!(self.image_type, ImageType::Undo | ImageType::Differencing)
    }
}

struct Parsed {
    info: Info,
    map_offset: u64,
    map_entries: u64,
    data_offset: u64,
}

/// Whether `dev` starts with a VDI pre-header. Cheap: one 4-byte read.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let mut sig = [0u8; 4];
    Ok(dev.total_size() >= PRE_HEADER + 4
        && dev.read_at(64, &mut sig).is_ok()
        && u32::from_le_bytes(sig) == SIGNATURE)
}

fn parse(dev: &mut dyn BlockDevice) -> Result<Parsed> {
    let len = dev.total_size();
    let mut h = [0u8; 512];
    if len < 512 {
        return Err(invalid("image is shorter than its header"));
    }
    dev.read_at(0, &mut h)?;
    if le32(&h, 64) != SIGNATURE {
        return Err(invalid("bad signature"));
    }
    let version = le32(&h, 68);
    let (major, minor) = ((version >> 16) as u16, version as u16);
    // Field offsets differ between the two header generations.
    let (type_off, comment, geometry_end, v1) = match major {
        0 => (72, 80, 352, false),
        1 => (76, 84, 368, true),
        _ => {
            return Err(Error::Unsupported(format!(
                "VDI: header version {major}.{minor}"
            )));
        }
    };
    if v1 && le32(&h, 72) < 384 {
        return Err(invalid("version 1 header is too short"));
    }
    let image_type = match le32(&h, type_off) {
        1 => ImageType::Dynamic,
        2 => ImageType::Fixed,
        3 => ImageType::Undo,
        4 => ImageType::Differencing,
        other => return Err(Error::Unsupported(format!("VDI: image type {other}"))),
    };
    let size = le64(&h, geometry_end);
    let block_size = le32(&h, geometry_end + 8);
    let (block_extra, blocks, uuids, map_offset, data_offset) = if v1 {
        (
            le32(&h, 380),
            u64::from(le32(&h, 384)),
            392,
            u64::from(le32(&h, 340)),
            u64::from(le32(&h, 344)),
        )
    } else {
        let blocks = u64::from(le32(&h, 364));
        let map = PRE_HEADER + HEADER0;
        (0, blocks, 372, map, map + blocks * 4)
    };
    if block_size == 0 || block_size > MAX_BLOCK || block_extra > MAX_BLOCK {
        return Err(invalid("unsupported block size"));
    }
    let needed = size.div_ceil(u64::from(block_size));
    if needed > blocks {
        return Err(invalid("block map is smaller than the disk"));
    }
    if needed
        .checked_mul(4)
        .and_then(|n| n.checked_add(map_offset))
        .is_none_or(|end| end > len)
    {
        return Err(invalid("block map lies outside the image"));
    }
    if map_offset < PRE_HEADER || data_offset > len {
        return Err(invalid("block map or data offset is out of range"));
    }
    let text = h.get(comment..comment + 256).unwrap_or(&[]);
    let text = text.split(|&b| b == 0).next().unwrap_or(&[]);
    Ok(Parsed {
        info: Info {
            version: (major, minor),
            image_type,
            size,
            block_size,
            block_extra,
            uuid: uuid(&h, uuids),
            modification_uuid: uuid(&h, uuids + 16),
            parent_uuid: uuid(&h, uuids + 32),
            parent_modification_uuid: if v1 { uuid(&h, uuids + 48) } else { [0; 16] },
            comment: String::from_utf8_lossy(text).into_owned(),
        },
        map_offset,
        map_entries: needed,
        data_offset,
    })
}

/// Read the header without opening the image.
pub fn inspect(dev: &mut dyn BlockDevice) -> Result<Info> {
    Ok(parse(dev)?.info)
}

/// Inputs an image cannot supply itself.
#[derive(Default)]
pub struct Options {
    parent: Option<Box<dyn BlockDevice>>,
    parent_ids: Option<([u8; 16], [u8; 16])>,
    strict_modification: bool,
}

impl Options {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parent of a differencing image. Its creation UUID must equal the
    /// child's parent UUID.
    pub fn parent(mut self, parent: Vdi) -> Self {
        self.parent_ids = Some((parent.info.uuid, parent.info.modification_uuid));
        self.parent = Some(Box::new(parent));
        self
    }

    /// Parent of a differencing image as an arbitrary device presenting
    /// the parent's guest-visible bytes. No identity check is possible.
    pub fn parent_device(mut self, parent: Box<dyn BlockDevice>) -> Self {
        self.parent_ids = None;
        self.parent = Some(parent);
        self
    }

    /// Also require the parent's modification UUID to equal the one the
    /// child recorded, i.e. refuse a parent written to after the child
    /// was created. Off by default.
    pub fn strict_parent_modification(mut self, strict: bool) -> Self {
        self.strict_modification = strict;
        self
    }
}

/// Read-only guest view of a VDI image.
pub struct Vdi {
    dev: Box<dyn BlockDevice>,
    parent: Option<Box<dyn BlockDevice>>,
    map: Vec<u32>,
    data_offset: u64,
    info: Info,
    cursor: u64,
}

impl std::fmt::Debug for Vdi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vdi")
            .field("info", &self.info)
            .field("has_parent", &self.parent.is_some())
            .finish_non_exhaustive()
    }
}

/// Open a dynamic or fixed image. A differencing image is refused with
/// [`Error::Unsupported`]; use [`open_with`] or [`open_path`].
pub fn open(dev: Box<dyn BlockDevice>) -> Result<Vdi> {
    open_with(dev, Options::default())
}

/// Open `dev`, taking the parent of a differencing image from `options`.
pub fn open_with(mut dev: Box<dyn BlockDevice>, options: Options) -> Result<Vdi> {
    let Parsed {
        info,
        map_offset,
        map_entries,
        data_offset,
    } = parse(dev.as_mut())?;
    let parent = if info.needs_parent() {
        let parent = options.parent.ok_or_else(|| {
            Error::Unsupported(
                "VDI: differencing image needs its parent; pass it through vdi::Options or use vdi::open_path"
                    .into(),
            )
        })?;
        if let Some((id, modification)) = options.parent_ids {
            if id != info.parent_uuid {
                return Err(invalid("parent UUID does not match"));
            }
            if options.strict_modification && modification != info.parent_modification_uuid {
                return Err(invalid("parent was modified after this image was created"));
            }
        }
        Some(parent)
    } else {
        None
    };
    // `map_entries * 4` was checked against the device size.
    let mut raw = vec![0u8; (map_entries * 4) as usize];
    dev.read_at(map_offset, &mut raw)?;
    Ok(Vdi {
        dev,
        parent,
        map: raw
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect(),
        data_offset,
        info,
        cursor: 0,
    })
}

/// A VDI in `dirs` whose creation UUID is `id`, skipping `seen` files.
fn find_by_uuid(
    dirs: &[PathBuf],
    id: [u8; 16],
    seen: &[PathBuf],
) -> Option<(PathBuf, Box<dyn BlockDevice>, Info)> {
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut names: Vec<PathBuf> = entries
            .take(MAX_DIR_ENTRIES)
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file())
            .collect();
        // `.vdi` files first, in a stable order.
        names.sort_by_key(|p| {
            let vdi = p.extension().is_some_and(|e| e.eq_ignore_ascii_case("vdi"));
            (!vdi, p.clone())
        });
        for path in names {
            let Ok(real) = std::fs::canonicalize(&path) else {
                continue;
            };
            if seen.contains(&real) {
                continue;
            }
            let Ok(file) = FileBackend::open_read_only(&path) else {
                continue;
            };
            let mut dev: Box<dyn BlockDevice> = Box::new(file);
            if !probe(dev.as_mut()).unwrap_or(false) {
                continue;
            }
            if let Ok(info) = inspect(dev.as_mut())
                && info.uuid == id
            {
                return Some((path, dev, info));
            }
        }
    }
    None
}

/// Open an image file and, for a differencing image, its whole parent
/// chain (see the module documentation for how parents are found).
pub fn open_path(path: impl AsRef<Path>) -> Result<Vdi> {
    let mut chain: Vec<Box<dyn BlockDevice>> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut current = path.as_ref().to_path_buf();
    let mut dev: Box<dyn BlockDevice> = Box::new(FileBackend::open_read_only(&current)?);
    let mut info = inspect(dev.as_mut())?;
    loop {
        seen.push(std::fs::canonicalize(&current)?);
        if seen.len() > MAX_CHAIN {
            return Err(invalid("differencing chain is too long"));
        }
        if !info.needs_parent() {
            chain.push(dev);
            break;
        }
        let dir = current.parent().unwrap_or(Path::new("")).to_path_buf();
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        let dirs = [dir.clone(), dir.join("..")];
        let (ppath, pdev, pinfo) =
            find_by_uuid(&dirs, info.parent_uuid, &seen).ok_or_else(|| {
                Error::InvalidImage(format!(
                    "VDI: no parent image with UUID {} found near {}",
                    format_uuid(&info.parent_uuid),
                    current.display()
                ))
            })?;
        chain.push(dev);
        current = ppath;
        dev = pdev;
        info = pinfo;
    }
    let mut below: Option<Vdi> = None;
    while let Some(dev) = chain.pop() {
        let options = match below.take() {
            Some(parent) => Options::new().parent(parent),
            None => Options::new(),
        };
        below = Some(open_with(dev, options)?);
    }
    below.ok_or_else(|| invalid("empty chain"))
}

/// Canonical text form of a UUID as VirtualBox stores it (the first
/// three fields little-endian).
pub fn format_uuid(u: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[3],
        u[2],
        u[1],
        u[0],
        u[5],
        u[4],
        u[7],
        u[6],
        u[8],
        u[9],
        u[10],
        u[11],
        u[12],
        u[13],
        u[14],
        u[15]
    )
}

impl Vdi {
    /// Header facts of this image.
    pub fn info(&self) -> &Info {
        &self.info
    }
}

impl BlockDevice for Vdi {
    fn block_size(&self) -> u32 {
        512
    }

    fn total_size(&self) -> u64 {
        self.info.size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        let size = self.info.size;
        let len = buf.len() as u64;
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(Error::OutOfBounds { offset, len, size });
        }
        let block = u64::from(self.info.block_size);
        let extra = u64::from(self.info.block_extra);
        while !buf.is_empty() {
            let in_block = offset % block;
            let n = (block - in_block).min(buf.len() as u64) as usize;
            let (chunk, rest) = buf.split_at_mut(n);
            let entry = usize::try_from(offset / block)
                .ok()
                .and_then(|i| self.map.get(i).copied())
                .unwrap_or(FREE);
            match (entry, &mut self.parent) {
                (ZERO, _) | (FREE, None) => chunk.fill(0),
                (FREE, Some(parent)) => {
                    let have = parent.total_size().saturating_sub(offset).min(n as u64) as usize;
                    let (head, tail) = chunk.split_at_mut(have);
                    if !head.is_empty() {
                        parent.read_at(offset, head)?;
                    }
                    tail.fill(0);
                }
                _ => {
                    // At most 2^32 * 2^31 + 2^32 + 2^31: no overflow.
                    let physical =
                        self.data_offset + u64::from(entry) * (block + extra) + extra + in_block;
                    self.dev.read_at(physical, chunk)?;
                }
            }
            offset += n as u64;
            buf = rest;
        }
        Ok(())
    }
}

impl Read for Vdi {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self
            .info
            .size
            .saturating_sub(self.cursor)
            .min(buf.len() as u64) as usize;
        if n != 0 {
            self.read_at(self.cursor, &mut buf[..n])
                .map_err(io::Error::other)?;
            self.cursor += n as u64;
        }
        Ok(n)
    }
}

impl Seek for Vdi {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.cursor = match pos {
            SeekFrom::Start(pos) => Some(pos),
            SeekFrom::Current(n) => self.cursor.checked_add_signed(n),
            SeekFrom::End(n) => self.info.size.checked_add_signed(n),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid seek"))?;
        Ok(self.cursor)
    }
}

impl Write for Vdi {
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
