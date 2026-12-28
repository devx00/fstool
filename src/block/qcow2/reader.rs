//! Read-only QCOW / qcow2 reader over any [`BlockDevice`].
//!
//! [`Qcow2Reader`] understands everything `docs/interop/qcow2.txt`
//! describes for reading, plus the original QCOW (version 1) format:
//!
//! - versions 1, 2 and 3, cluster sizes 512 B to 2 MiB;
//! - standard and extended (subcluster) L2 entries, zero clusters;
//! - zlib and zstd compressed clusters, including descriptors that span
//!   host clusters or run to the end of the file;
//! - external data files, raw (`data-file-raw`) or not;
//! - backing chains whose members are qcow2, qcow, raw or any other
//!   container fstool opens, of any size;
//! - `crypt_method` 1 (legacy AES-CBC) and 2 (LUKS) behind the
//!   `qcow2-crypto` feature;
//! - internal snapshots, their saved VM state, and L1 tables of a
//!   different size than the active one;
//! - refcounts of every width (1 to 64 bits) for inspection, the feature
//!   name table and the bitmap directory;
//! - dirty images (the mapping is valid; only refcounts may be stale).
//!
//! It never writes. Unlike [`Qcow2Backend`](super::Qcow2Backend) it does
//! not need a host path: [`Qcow2Reader::from_device`] reads an image out
//! of whatever device the caller already holds.
//!
//! ## Untrusted images
//!
//! A qcow2 header can name two other files: a *backing file* and an
//! *external data file*. Both are plain strings chosen by whoever made
//! the image, so an image from an untrusted source can point at any path
//! the process can read (`/etc/shadow`, a block device, …) and have its
//! contents served as disk data. [`Qcow2Options::external`] decides what
//! happens:
//!
//! | [`ExternalPolicy`]  | behaviour                                              |
//! |---------------------|--------------------------------------------------------|
//! | `Unrestricted`      | qemu's rule: absolute names as-is, relative names against the image's directory. **The default**, and what `Qcow2Backend` has always done. |
//! | `ImageDirectory`    | only names that resolve — after following symlinks — to a file inside the image's own directory; absolute names and `..` are refused. |
//! | `Refuse`            | any image that references another file fails to open.  |
//!
//! Independently of the policy the caller can hand over the devices
//! itself ([`Qcow2Options::backing_device`],
//! [`Qcow2Options::data_file_device`]) or install a
//! [resolver](Qcow2Options::resolver) that is asked for every reference
//! in the chain; then no path named by the image is ever opened.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use super::header::{self, Header, VERSION_V1};
use super::l1l2::{COMPRESSED, COPIED, OFFSET_MASK, ZERO};
use super::{InternalSnapshot, MAX_BACKING_DEPTH, compress, internal};
use crate::block::{BlockDevice, FileBackend};
use crate::{Error, Result};

/// Upper bound on the memory the L2 table cache may hold.
const L2_CACHE_BYTES: u64 = 16 << 20;
/// Largest bitmap directory read into memory (qemu's own limit is
/// 1024 bytes × 65535 bitmaps).
const MAX_BITMAP_DIRECTORY: u64 = 64 << 20;
const MAX_BITMAPS: u32 = 65535;
/// Subclusters per cluster with extended L2 entries.
const SUBCLUSTERS: u64 = 32;

/// What to do with the file names an image's header contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ExternalPolicy {
    /// Open whatever the header names: absolute paths as they are,
    /// relative ones against the image's directory. This is qemu's
    /// behaviour and fstool's historical one; do not use it on images
    /// from an untrusted source.
    #[default]
    Unrestricted,
    /// Open only files inside the image's own directory. Absolute names,
    /// names with `..` and names that leave the directory through a
    /// symlink are refused.
    ImageDirectory,
    /// Refuse to open any image that needs another file.
    Refuse,
}

/// Which kind of file an image refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalRole {
    /// The backing file: supplies every cluster the image has not
    /// allocated. The device a resolver returns is used as the guest
    /// view of the parent, so a qcow2 parent must be opened first.
    Backing,
    /// The external data file: raw storage for the image's clusters.
    DataFile,
}

impl ExternalRole {
    fn what(self) -> &'static str {
        match self {
            ExternalRole::Backing => "backing file",
            ExternalRole::DataFile => "external data file",
        }
    }
}

/// One reference from an image to another file, as passed to a
/// [resolver](Qcow2Options::resolver).
#[derive(Debug)]
#[non_exhaustive]
pub struct ExternalRef<'a> {
    pub role: ExternalRole,
    /// The name exactly as the header spells it. Untrusted.
    pub name: &'a str,
    /// The declared backing format (`"qcow2"`, `"raw"`, `"vmdk"`, …).
    pub format: Option<&'a str>,
    /// Directory of the referring image, when it was opened from a path.
    pub image_dir: Option<&'a Path>,
    /// 0 for the image the caller opened, 1 for its parent, and so on.
    pub depth: usize,
}

type Resolver<'a> = Box<dyn FnMut(&ExternalRef<'_>) -> Result<Box<dyn BlockDevice>> + 'a>;
type PathGuard<'a> = Box<dyn Fn(&Path) -> Result<()> + 'a>;

/// Options for [`Qcow2Reader::open_with`] and
/// [`Qcow2Reader::from_device_with`]. The default opens the active disk
/// of an unencrypted image with [`ExternalPolicy::Unrestricted`].
#[derive(Default)]
pub struct Qcow2Options<'a> {
    password: Option<String>,
    policy: ExternalPolicy,
    resolver: Option<Resolver<'a>>,
    backing: Option<Box<dyn BlockDevice>>,
    data_file: Option<Box<dyn BlockDevice>>,
    snapshot: Option<String>,
    allow_corrupt: bool,
    image_dir: Option<PathBuf>,
    guard: Option<PathGuard<'a>>,
}

impl<'a> Qcow2Options<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Passphrase for an encrypted image. Also offered to every encrypted
    /// image further down the backing chain.
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// How header-named files are resolved; see [`ExternalPolicy`].
    pub fn external(mut self, policy: ExternalPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Resolve every backing-file and data-file reference in the chain
    /// through `resolver` instead of the file system. The policy is not
    /// consulted; an error from the resolver fails the open.
    pub fn resolver(
        mut self,
        resolver: impl FnMut(&ExternalRef<'_>) -> Result<Box<dyn BlockDevice>> + 'a,
    ) -> Self {
        self.resolver = Some(Box::new(resolver));
        self
    }

    /// Use `dev` as the guest view of the opened image's backing file,
    /// whatever the header names.
    pub fn backing_device(mut self, dev: Box<dyn BlockDevice>) -> Self {
        self.backing = Some(dev);
        self
    }

    /// Use `dev` as the opened image's external data file.
    pub fn data_file_device(mut self, dev: Box<dyn BlockDevice>) -> Self {
        self.data_file = Some(dev);
        self
    }

    /// Open the disk saved in the internal snapshot with this ID or name
    /// rather than the active disk.
    pub fn snapshot(mut self, selector: impl Into<String>) -> Self {
        self.snapshot = Some(selector.into());
        self
    }

    /// Read an image whose header carries the *corrupt* bit. Such an
    /// image is refused by default: a writer found its metadata
    /// inconsistent, so what it maps may be wrong.
    pub fn allow_corrupt(mut self, allow: bool) -> Self {
        self.allow_corrupt = allow;
        self
    }

    /// The directory relative names are resolved against, for an image
    /// opened from a device. A path-based open sets it itself.
    pub fn image_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.image_dir = Some(dir.into());
        self
    }

    /// Check every path about to be opened for a reference.
    pub(super) fn path_guard(mut self, guard: impl Fn(&Path) -> Result<()> + 'a) -> Self {
        self.guard = Some(Box::new(guard));
        self
    }
}

/// One persistent dirty bitmap from the bitmap directory.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BitmapInfo {
    pub name: String,
    /// Bit 0 in-use (inconsistent), bit 1 auto, bit 2 extra-data-compatible.
    pub flags: u32,
    /// 1 = dirty tracking bitmap.
    pub kind: u8,
    /// log2 of the bytes one bit covers.
    pub granularity_bits: u8,
    pub table_offset: u64,
    /// Entries (clusters) in the bitmap table.
    pub table_size: u32,
}

/// Status of one byte range of the guest disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Extent {
    /// Reads as zeros, whatever the backing file holds.
    Zero,
    /// Falls through to the backing file.
    Unallocated,
    /// Plain data; the payload is the host offset of the *cluster*.
    Data(u64),
    /// A compressed cluster: `len` bytes at `host` in the image file.
    Compressed { host: u64, len: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sub {
    Zero,
    Unallocated,
    Data,
}

/// A read-only [`BlockDevice`] over a QCOW or qcow2 image.
pub struct Qcow2Reader {
    dev: Box<dyn BlockDevice>,
    dev_len: u64,
    header: Header,
    /// Guest size: the header's, or the opened snapshot's.
    size: u64,
    cluster_size: u64,
    /// Entries per L2 table.
    l2_entries: u64,
    /// Bytes one L2 table occupies.
    l2_bytes: u64,
    l1: Vec<u64>,
    /// Cached L2 tables as big-endian-decoded words, by host offset.
    l2_cache: HashMap<u64, Vec<u64>>,
    l2_cache_cap: usize,
    data: Option<Box<dyn BlockDevice>>,
    backing: Option<Box<dyn BlockDevice>>,
    backing_file: Option<String>,
    backing_format: Option<String>,
    /// Saved VM state of the opened snapshot: guest offset and length.
    vm_state: Option<(u64, u64)>,
    /// The most recently inflated cluster, by guest cluster offset.
    decomp: Option<(u64, Vec<u8>)>,
    #[cfg(feature = "qcow2-crypto")]
    crypt: Option<super::crypto::Qcow2Crypt>,
    cursor: u64,
}

impl std::fmt::Debug for Qcow2Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Qcow2Reader")
            .field("version", &self.header.version)
            .field("cluster_size", &self.cluster_size)
            .field("virtual_size", &self.size)
            .field("backing_file", &self.backing_file)
            .finish()
    }
}

/// True when `dev` starts with the QCOW magic and a version this module
/// reads (1, 2 or 3). Cheap: reads eight bytes.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let mut head = [0u8; 8];
    if dev.total_size() < header::V1_HEADER_LEN as u64 {
        return Ok(false);
    }
    dev.read_at(0, &mut head)?;
    let version = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    Ok(head[..4] == header::MAGIC && (1..=3).contains(&version))
}

/// [`Qcow2Reader::from_device`] as a free function, matching the other
/// block containers.
pub fn open(dev: Box<dyn BlockDevice>) -> Result<Qcow2Reader> {
    Qcow2Reader::from_device(dev)
}

/// [`Qcow2Reader::from_device_with`] as a free function.
pub fn open_with(dev: Box<dyn BlockDevice>, opts: Qcow2Options<'_>) -> Result<Qcow2Reader> {
    Qcow2Reader::from_device_with(dev, opts)
}

fn refused(role: ExternalRole, name: &str, why: &str) -> Error {
    Error::Unsupported(format!(
        "qcow2: the image names {} `{name}`, refused: {why}",
        role.what()
    ))
}

/// Turn a header-supplied name into a host path under `policy`.
fn resolve_path(
    dir: Option<&Path>,
    name: &str,
    role: ExternalRole,
    policy: ExternalPolicy,
) -> Result<PathBuf> {
    if policy == ExternalPolicy::Refuse {
        return Err(refused(
            role,
            name,
            "external references are disabled by the open options",
        ));
    }
    // qemu also accepts `json:{…}` and `protocol:…` pseudo-filenames
    // (nbd, http, …). Those are never opened here.
    if name.starts_with("json:") || name.contains("://") {
        return Err(refused(role, name, "not a plain file name"));
    }
    let candidate = Path::new(name);
    let dir = match dir {
        Some(d) if d.as_os_str().is_empty() => Some(Path::new(".")),
        other => other,
    };
    match policy {
        ExternalPolicy::Unrestricted => {
            if candidate.is_absolute() {
                return Ok(candidate.to_path_buf());
            }
            let dir = dir.ok_or_else(|| {
                refused(
                    role,
                    name,
                    "the image was opened from a device, so there is no directory to \
                     resolve it against — supply the device, a resolver or `image_dir`",
                )
            })?;
            Ok(dir.join(candidate))
        }
        _ => {
            if candidate.is_absolute()
                || candidate
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
            {
                return Err(refused(
                    role,
                    name,
                    "only files inside the image's directory are allowed",
                ));
            }
            let dir = dir.ok_or_else(|| {
                refused(
                    role,
                    name,
                    "the image was opened from a device, so it has no directory",
                )
            })?;
            // Symlinks are followed before the containment check, so a
            // link inside the directory cannot lead out of it.
            let root = dir.canonicalize()?;
            let path = root.join(candidate).canonicalize().map_err(|e| {
                Error::InvalidImage(format!(
                    "qcow2: {} `{name}` not found in {}: {e}",
                    role.what(),
                    root.display()
                ))
            })?;
            if !path.starts_with(&root) {
                return Err(refused(
                    role,
                    name,
                    "it resolves outside the image's directory",
                ));
            }
            Ok(path)
        }
    }
}

fn file_has_qcow_magic(path: &Path) -> Result<bool> {
    let mut magic = [0u8; 4];
    let mut file = std::fs::File::open(path)?;
    Ok(file.read_exact(&mut magic).is_ok() && magic == header::MAGIC)
}

/// Fill `buf` from `dev` at `offset`; bytes past the device's end read as
/// zeros, as they do for qemu on a file shorter than its metadata implies.
fn read_zero_fill(dev: &mut dyn BlockDevice, offset: u64, buf: &mut [u8]) -> Result<()> {
    let avail = dev
        .total_size()
        .saturating_sub(offset)
        .min(buf.len() as u64) as usize;
    let (head, tail) = buf.split_at_mut(avail);
    if !head.is_empty() {
        dev.read_at(offset, head)?;
    }
    tail.fill(0);
    Ok(())
}

fn be64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

impl Qcow2Reader {
    /// Open the image at `path` with the default options: unencrypted,
    /// active disk, [`ExternalPolicy::Unrestricted`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path, Qcow2Options::default())
    }

    /// Open the image at `path`. Relative backing and data file names
    /// resolve against `path`'s directory unless
    /// [`Qcow2Options::image_dir`] overrides it.
    pub fn open_with(path: impl AsRef<Path>, mut opts: Qcow2Options<'_>) -> Result<Self> {
        let path = path.as_ref();
        if opts.image_dir.is_none() {
            opts.image_dir = Some(path.parent().unwrap_or(Path::new("")).to_path_buf());
        }
        let dev = Box::new(FileBackend::open_read_only(path)?);
        Self::from_device_with(dev, opts)
    }

    /// Read an image out of `dev` with the default options. With no
    /// directory to resolve names against, an image that refers to a
    /// relative backing or data file fails to open; use
    /// [`from_device_with`](Self::from_device_with) to supply them.
    pub fn from_device(dev: Box<dyn BlockDevice>) -> Result<Self> {
        Self::from_device_with(dev, Qcow2Options::default())
    }

    /// Read an image out of `dev`. `dev` is only ever read.
    pub fn from_device_with(dev: Box<dyn BlockDevice>, mut opts: Qcow2Options<'_>) -> Result<Self> {
        let top = Top {
            backing: opts.backing.take(),
            data_file: opts.data_file.take(),
            snapshot: opts.snapshot.take(),
        };
        let dir = opts.image_dir.take();
        Self::build(dev, dir.as_deref(), &mut opts, 0, top)
    }

    fn open_chained(path: &Path, opts: &mut Qcow2Options<'_>, depth: usize) -> Result<Self> {
        let dev = Box::new(FileBackend::open_read_only(path)?);
        let dir = path.parent().unwrap_or(Path::new(""));
        Self::build(dev, Some(dir), opts, depth, Top::default())
    }

    fn build(
        mut dev: Box<dyn BlockDevice>,
        dir: Option<&Path>,
        opts: &mut Qcow2Options<'_>,
        depth: usize,
        top: Top,
    ) -> Result<Self> {
        let dev_len = dev.total_size();
        let header = read_header(dev.as_mut(), dev_len)?;
        if header.is_corrupt() && !opts.allow_corrupt {
            return Err(Error::InvalidImage(
                "qcow2: the image is marked corrupt (incompatible feature bit 1): a writer \
                 found its metadata inconsistent — repair it with `qemu-img check -r all`, \
                 or open it with `allow_corrupt`"
                    .into(),
            ));
        }
        let cluster_size = header.cluster_size();
        let l2_entries = header.l2_entries_per_cluster();
        let l2_bytes = header.l2_table_bytes();

        // Which L1 table: the active one, or a snapshot's.
        let mut size = header.size;
        let mut l1_offset = header.l1_table_offset;
        let mut l1_size = header.l1_size;
        let mut vm_state = None;
        if let Some(selector) = top.snapshot.as_deref() {
            let saved = pick_snapshot(internal::parse(dev.as_mut(), &header)?, selector)?;
            size = saved.virtual_size;
            l1_offset = saved.l1_table_offset;
            l1_size = saved.l1_size;
            // qemu stores the VM state in the guest address space, at the
            // first L1 entry past the disk as it was sized at the time.
            let span = cluster_size
                .checked_mul(l2_entries)
                .ok_or_else(|| Error::InvalidImage("qcow2: L2 coverage overflows".into()))?;
            let base = size.div_ceil(span).checked_mul(span).ok_or_else(|| {
                Error::InvalidImage("qcow2: snapshot VM state offset overflows".into())
            })?;
            vm_state = Some((base, saved.vm_state_size));
        }
        let l1 = load_l1(dev.as_mut(), dev_len, l1_offset, l1_size)?;

        #[cfg(feature = "qcow2-crypto")]
        let crypt = key_cipher(dev.as_mut(), &header, opts.password.as_deref())?;
        #[cfg(not(feature = "qcow2-crypto"))]
        if header.crypt_method != header::crypt::NONE {
            return Err(Error::Unsupported(format!(
                "qcow2: image is encrypted (crypt_method {}) — rebuild fstool with \
                 the `qcow2-crypto` feature to open it",
                header.crypt_method
            )));
        }

        let backing_file = backing_name(dev.as_mut(), dev_len, &header)?;
        let backing_format = header
            .extensions
            .iter()
            .find(|e| e.kind == header::ext_type::BACKING_FORMAT)
            .and_then(|e| e.as_str())
            .map(|s| s.trim_end_matches('\0').to_owned())
            .filter(|s| !s.is_empty());
        let backing = match (&backing_file, top.backing) {
            (_, Some(dev)) => Some(dev),
            (Some(name), None) => Some(Self::resolve(
                ExternalRole::Backing,
                name,
                backing_format.as_deref(),
                dir,
                opts,
                depth,
            )?),
            (None, None) => None,
        };

        let data = if header.has_external_data_file() {
            Some(match top.data_file {
                Some(dev) => dev,
                None => {
                    let name = header.external_data_file_name().ok_or_else(|| {
                        Error::InvalidImage(
                            "qcow2: the image uses an external data file but its header \
                             does not name one — supply it with `data_file_device`"
                                .into(),
                        )
                    })?;
                    Self::resolve(ExternalRole::DataFile, name, None, dir, opts, depth)?
                }
            })
        } else {
            None
        };

        let l2_cache_cap = (L2_CACHE_BYTES / l2_bytes.max(1)).clamp(1, 64) as usize;
        Ok(Self {
            dev,
            dev_len,
            header,
            size,
            cluster_size,
            l2_entries,
            l2_bytes,
            l1,
            l2_cache: HashMap::new(),
            l2_cache_cap,
            data,
            backing,
            backing_file,
            backing_format,
            vm_state,
            decomp: None,
            #[cfg(feature = "qcow2-crypto")]
            crypt,
            cursor: 0,
        })
    }

    /// Produce the device behind one header-named reference.
    fn resolve(
        role: ExternalRole,
        name: &str,
        format: Option<&str>,
        dir: Option<&Path>,
        opts: &mut Qcow2Options<'_>,
        depth: usize,
    ) -> Result<Box<dyn BlockDevice>> {
        // Bounds a legitimately long chain and a cycle alike.
        if depth >= MAX_BACKING_DEPTH {
            return Err(Error::InvalidImage(format!(
                "qcow2: backing chain deeper than {MAX_BACKING_DEPTH} images (possible loop)"
            )));
        }
        if let Some(resolver) = opts.resolver.as_mut() {
            return resolver(&ExternalRef {
                role,
                name,
                format,
                image_dir: dir,
                depth,
            });
        }
        let path = resolve_path(dir, name, role, opts.policy)?;
        if let Some(guard) = &opts.guard {
            guard(&path)?;
        }
        if !path.exists() {
            return Err(Error::InvalidImage(format!(
                "qcow2: {} `{name}` not found (looked at {})",
                role.what(),
                path.display()
            )));
        }
        if role == ExternalRole::DataFile || format == Some("raw") {
            return Ok(Box::new(FileBackend::open_read_only(&path)?));
        }
        // A declared qcow/qcow2 parent, or an undeclared one that carries
        // the magic, continues the chain under the same options. Anything
        // else — vmdk, vhdx, vdi, … — goes through the generic opener.
        if matches!(format, Some("qcow2" | "qcow")) || file_has_qcow_magic(&path)? {
            return Ok(Box::new(Self::open_chained(&path, opts, depth + 1)?));
        }
        crate::block::open_image_read_only(&path)
    }

    /// The decoded header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The backing file name as the header spells it.
    pub fn backing_file(&self) -> Option<&str> {
        self.backing_file.as_deref()
    }

    /// The declared backing format, if the header carries one.
    pub fn backing_format(&self) -> Option<&str> {
        self.backing_format.as_deref()
    }

    /// The external data file name as the header spells it.
    pub fn data_file_name(&self) -> Option<&str> {
        self.header.external_data_file_name()
    }

    /// True when cluster data is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.header.crypt_method != header::crypt::NONE
    }

    /// The image's internal snapshots, in table order.
    pub fn snapshots(&mut self) -> Result<Vec<InternalSnapshot>> {
        internal::parse(self.dev.as_mut(), &self.header)
    }

    /// Bytes of saved VM state in the opened snapshot; 0 for the active
    /// disk and for disk-only snapshots.
    pub fn vm_state_size(&self) -> u64 {
        self.vm_state.map_or(0, |(_, len)| len)
    }

    /// Read from the opened snapshot's saved VM state (the stream
    /// `savevm` wrote), `offset` bytes in.
    pub fn read_vm_state(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let (base, size) = self.vm_state.unwrap_or((0, 0));
        let len = buf.len() as u64;
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(Error::OutOfBounds { offset, len, size });
        }
        let at = base
            .checked_add(offset)
            .ok_or(Error::OutOfBounds { offset, len, size })?;
        self.read_mapped(at, buf, false)
    }

    /// The reference count of host cluster `index`, for any refcount
    /// width. QCOW version 1 images have no refcounts.
    pub fn cluster_refcount(&mut self, index: u64) -> Result<u64> {
        if self.header.version == VERSION_V1 {
            return Err(Error::Unsupported(
                "qcow (v1): the format has no reference counts".into(),
            ));
        }
        let bits = u64::from(self.header.refcount_bits());
        let cs = self.cluster_size;
        let per_block = cs * 8 / bits;
        let table_entries = u64::from(self.header.refcount_table_clusters) * cs / 8;
        let slot = index / per_block;
        if slot >= table_entries {
            return Ok(0);
        }
        let invalid = || Error::InvalidImage("qcow2: refcount structure out of bounds".into());
        let entry_at = self
            .header
            .refcount_table_offset
            .checked_add(slot * 8)
            .filter(|&at| at.checked_add(8).is_some_and(|end| end <= self.dev_len))
            .ok_or_else(invalid)?;
        let mut raw = [0u8; 8];
        self.dev.read_at(entry_at, &mut raw)?;
        let block = u64::from_be_bytes(raw) & !0x1ff;
        if block == 0 {
            return Ok(0);
        }
        let within = index % per_block;
        // Entries narrower than a byte are packed least significant
        // first; wider ones are big-endian integers.
        let (byte, width) = if bits < 8 {
            (within * bits / 8, 1)
        } else {
            (within * (bits / 8), (bits / 8) as usize)
        };
        let at = block
            .checked_add(byte)
            .filter(|&at| {
                at.checked_add(width as u64)
                    .is_some_and(|end| end <= self.dev_len)
            })
            .ok_or_else(invalid)?;
        self.dev.read_at(at, &mut raw[..width])?;
        if bits < 8 {
            let shift = (within * bits) % 8;
            return Ok(u64::from(raw[0] >> shift) & ((1 << bits) - 1));
        }
        Ok(raw[..width]
            .iter()
            .fold(0u64, |v, &b| v << 8 | u64::from(b)))
    }

    /// The persistent bitmaps the bitmap directory lists. Their contents
    /// do not affect what the disk reads as.
    pub fn bitmaps(&mut self) -> Result<Vec<BitmapInfo>> {
        let Some(ext) = self.header.bitmaps_extension() else {
            return Ok(Vec::new());
        };
        let invalid = || Error::InvalidImage("qcow2: malformed bitmap directory".into());
        if ext.nb_bitmaps > MAX_BITMAPS
            || ext.directory_size > MAX_BITMAP_DIRECTORY
            || ext
                .directory_offset
                .checked_add(ext.directory_size)
                .is_none_or(|end| end > self.dev_len)
        {
            return Err(invalid());
        }
        let mut dir = vec![0u8; ext.directory_size as usize];
        self.dev.read_at(ext.directory_offset, &mut dir)?;
        let mut out = Vec::new();
        let mut at = 0usize;
        for _ in 0..ext.nb_bitmaps {
            let table_offset = be64(&dir, at).ok_or_else(invalid)?;
            let table_size = be32(&dir, at + 8).ok_or_else(invalid)?;
            let flags = be32(&dir, at + 12).ok_or_else(invalid)?;
            let fixed = dir.get(at + 16..at + 24).ok_or_else(invalid)?;
            let (kind, granularity_bits) = (fixed[0], fixed[1]);
            let name_len = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
            let extra = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]) as usize;
            let name_at = (at + 24).checked_add(extra).ok_or_else(invalid)?;
            let name_end = name_at.checked_add(name_len).ok_or_else(invalid)?;
            let name = dir.get(name_at..name_end).ok_or_else(invalid)?;
            out.push(BitmapInfo {
                name: String::from_utf8_lossy(name).into_owned(),
                flags,
                kind,
                granularity_bits,
                table_offset,
                table_size,
            });
            at = name_end.checked_next_multiple_of(8).ok_or_else(invalid)?;
        }
        Ok(out)
    }

    /// One L2 table, from the cache or the image.
    fn l2_table(&mut self, offset: u64) -> Result<&[u64]> {
        if !self.l2_cache.contains_key(&offset) {
            if offset
                .checked_add(self.l2_bytes)
                .is_none_or(|end| end > self.dev_len)
            {
                return Err(Error::InvalidImage(format!(
                    "qcow2: L2 table at {offset:#x} lies outside the {}-byte image",
                    self.dev_len
                )));
            }
            let mut raw = vec![0u8; self.l2_bytes as usize];
            self.dev.read_at(offset, &mut raw)?;
            let words = raw
                .as_chunks::<8>()
                .0
                .iter()
                .map(|&c| u64::from_be_bytes(c))
                .collect();
            if self.l2_cache.len() >= self.l2_cache_cap
                && let Some(&victim) = self.l2_cache.keys().next()
            {
                self.l2_cache.remove(&victim);
            }
            self.l2_cache.insert(offset, words);
        }
        Ok(self.l2_cache.get(&offset).map_or(&[], Vec::as_slice))
    }

    /// Classify the bytes at guest address `vaddr`. Returns the extent and
    /// how many bytes from `vaddr` on it covers (never past the cluster).
    fn map(&mut self, vaddr: u64) -> Result<(Extent, u64)> {
        let cs = self.cluster_size;
        let cluster_bits = self.header.cluster_bits;
        let in_cluster = vaddr & (cs - 1);
        let rest = cs - in_cluster;
        let cluster_index = vaddr >> cluster_bits;
        let l1_index = cluster_index / self.l2_entries;
        let l2_index = (cluster_index % self.l2_entries) as usize;
        let v1 = self.header.version == VERSION_V1;
        let Some(&l1_entry) = usize::try_from(l1_index).ok().and_then(|i| self.l1.get(i)) else {
            return Ok((Extent::Unallocated, rest));
        };
        let l2_offset = if v1 { l1_entry } else { l1_entry & OFFSET_MASK };
        if l2_offset == 0 {
            return Ok((Extent::Unallocated, rest));
        }
        if !v1 && l2_offset & (cs - 1) != 0 {
            return Err(Error::InvalidImage(format!(
                "qcow2: L2 table offset {l2_offset:#x} is not cluster-aligned"
            )));
        }
        let extended = self.header.extended_l2();
        let table = self.l2_table(l2_offset)?;
        let missing = || Error::InvalidImage("qcow2: L2 index outside its table".into());
        let (entry, bitmap) = if extended {
            (
                *table.get(2 * l2_index).ok_or_else(missing)?,
                *table.get(2 * l2_index + 1).ok_or_else(missing)?,
            )
        } else {
            (*table.get(l2_index).ok_or_else(missing)?, 0)
        };

        if v1 {
            // Version 1: bit 63 marks a compressed cluster whose byte
            // length sits in the `cluster_bits` bits below it.
            if entry & (1 << 63) != 0 {
                let shift = 63 - cluster_bits;
                let host = entry & ((1u64 << shift) - 1);
                let len = (entry >> shift) & (cs - 1);
                return Ok((Extent::Compressed { host, len }, rest));
            }
            return Ok(match entry {
                0 => (Extent::Unallocated, rest),
                host => (Extent::Data(host), rest),
            });
        }

        let has_data_file = self.data.is_some();
        if entry & COMPRESSED != 0 {
            if has_data_file {
                return Err(Error::InvalidImage(
                    "qcow2: compressed cluster in an image with an external data file".into(),
                ));
            }
            // Low x bits: host byte offset. The rest, up to bit 61: the
            // number of *additional* 512-byte sectors the stream touches.
            let x = 62 - (cluster_bits - 8);
            let host = entry & ((1u64 << x) - 1);
            let sectors = ((entry >> x) & ((1u64 << (cluster_bits - 8)) - 1)) + 1;
            let len = sectors * 512 - (host & 511);
            return Ok((Extent::Compressed { host, len }, rest));
        }
        let host = entry & OFFSET_MASK;
        if host & (cs - 1) != 0 {
            return Err(Error::InvalidImage(format!(
                "qcow2: data cluster offset {host:#x} is not cluster-aligned"
            )));
        }
        // Offset 0 is a real location in an external data file; there the
        // COPIED flag tells an allocated cluster from an absent one.
        let allocated = host != 0 || (has_data_file && entry & COPIED != 0);
        if !extended {
            // Bit 0 is the zero flag from version 3 on, reserved before.
            return Ok(if self.header.version >= 3 && entry & ZERO != 0 {
                (Extent::Zero, rest)
            } else if allocated {
                (Extent::Data(host), rest)
            } else {
                (Extent::Unallocated, rest)
            });
        }

        // Extended entry: 32 subclusters, an allocation bit (low half)
        // and a reads-as-zero bit (high half) for each.
        let sub_size = cs / SUBCLUSTERS;
        let classify = |i: u64| -> Option<Sub> {
            let alloc = bitmap >> i & 1 != 0;
            let zero = bitmap >> (32 + i) & 1 != 0;
            match (allocated, alloc, zero) {
                (true, true, true) | (false, true, _) => None,
                (_, _, true) => Some(Sub::Zero),
                (true, true, false) => Some(Sub::Data),
                (_, false, false) => Some(Sub::Unallocated),
            }
        };
        let first = in_cluster / sub_size;
        let kind = classify(first).ok_or_else(|| {
            Error::InvalidImage(format!(
                "qcow2: invalid subcluster bitmap {bitmap:#018x} in an extended L2 entry"
            ))
        })?;
        let mut end = first + 1;
        while end < SUBCLUSTERS && classify(end) == Some(kind) {
            end += 1;
        }
        let run = end * sub_size - in_cluster;
        Ok(match kind {
            Sub::Zero => (Extent::Zero, run),
            Sub::Unallocated => (Extent::Unallocated, run),
            Sub::Data => (Extent::Data(host), run),
        })
    }

    /// Read plain data: `out.len()` bytes at `in_cluster` within the
    /// cluster stored at `host`, decrypting when the image is encrypted.
    fn read_data(
        &mut self,
        host: u64,
        guest_cluster: u64,
        in_cluster: u64,
        out: &mut [u8],
    ) -> Result<()> {
        let overflow = || Error::InvalidImage("qcow2: data cluster offset overflows".into());
        let src: &mut dyn BlockDevice = match self.data.as_mut() {
            Some(data) => data.as_mut(),
            None => self.dev.as_mut(),
        };
        #[cfg(not(feature = "qcow2-crypto"))]
        let _ = guest_cluster;
        #[cfg(feature = "qcow2-crypto")]
        if let Some(crypt) = &self.crypt {
            // Encryption works on 512-byte units: widen the request to
            // unit bounds, which never leaves the cluster.
            let unit = u64::from(crypt.sector_size());
            let lo = in_cluster / unit * unit;
            let hi = (in_cluster + out.len() as u64).div_ceil(unit) * unit;
            let mut scratch = vec![0u8; (hi - lo) as usize];
            read_zero_fill(
                src,
                host.checked_add(lo).ok_or_else(overflow)?,
                &mut scratch,
            )?;
            // LUKS counts sectors from where the cluster sits in the
            // file, the legacy scheme from where it sits in the guest.
            let base = if crypt.uses_host_offset() {
                host
            } else {
                guest_cluster
            };
            crypt.decrypt(base.checked_add(lo).ok_or_else(overflow)?, &mut scratch)?;
            let from = (in_cluster - lo) as usize;
            out.copy_from_slice(&scratch[from..from + out.len()]);
            return Ok(());
        }
        read_zero_fill(src, host.checked_add(in_cluster).ok_or_else(overflow)?, out)
    }

    /// Make `self.decomp` hold the inflated cluster at `guest_cluster`.
    /// Compressed clusters are stored in the clear even in an encrypted
    /// image, as in qemu.
    fn inflate(&mut self, guest_cluster: u64, host: u64, len: u64) -> Result<()> {
        if self
            .decomp
            .as_ref()
            .is_some_and(|(k, _)| *k == guest_cluster)
        {
            return Ok(());
        }
        if len == 0 || host >= self.dev_len {
            return Err(Error::InvalidImage(format!(
                "qcow2: compressed cluster at {host:#x} (+{len}) lies outside the image"
            )));
        }
        // The sector count rounds up, so the descriptor of the last
        // cluster in the file may reach past its end; `len` itself is at
        // most two clusters.
        let take = len.min(self.dev_len - host) as usize;
        let mut packed = vec![0u8; take];
        self.dev.read_at(host, &mut packed)?;
        let cs = self.cluster_size as usize;
        let mut plain = compress::decompress_cluster(self.header.compression_type, &packed, cs)?;
        plain.resize(cs, 0);
        self.decomp = Some((guest_cluster, plain));
        Ok(())
    }

    /// The shared read loop. `disk` selects the guest disk (reads fall
    /// through to the backing file); the VM state never does.
    fn read_mapped(&mut self, mut offset: u64, mut buf: &mut [u8], disk: bool) -> Result<()> {
        let cs = self.cluster_size;
        while !buf.is_empty() {
            let (extent, run) = self.map(offset)?;
            let in_cluster = offset & (cs - 1);
            let guest_cluster = offset - in_cluster;
            let mut take = (run.min(buf.len() as u64)) as usize;
            // Clusters laid out back to back on the host are read at once.
            if let Extent::Data(host) = extent
                && !self.is_encrypted()
                && in_cluster + run == cs
            {
                let mut next_guest = guest_cluster;
                let mut next_host = host;
                while take < buf.len() {
                    let (Some(g), Some(h)) =
                        (next_guest.checked_add(cs), next_host.checked_add(cs))
                    else {
                        break;
                    };
                    if self.map(g)? != (Extent::Data(h), cs) {
                        break;
                    }
                    (next_guest, next_host) = (g, h);
                    take += (cs as usize).min(buf.len() - take);
                }
            }
            let (chunk, rest) = buf.split_at_mut(take);
            match extent {
                Extent::Zero => chunk.fill(0),
                Extent::Unallocated => match self.backing.as_mut().filter(|_| disk) {
                    // An overlay may be larger than its parent: past the
                    // parent's end there is nothing, so zeros.
                    Some(backing) => read_zero_fill(backing.as_mut(), offset, chunk)?,
                    None => chunk.fill(0),
                },
                Extent::Data(host) => self.read_data(host, guest_cluster, in_cluster, chunk)?,
                Extent::Compressed { host, len } => {
                    self.inflate(guest_cluster, host, len)?;
                    let from = in_cluster as usize;
                    let plain = self
                        .decomp
                        .as_ref()
                        .and_then(|(_, p)| p.get(from..from + take))
                        .ok_or_else(|| {
                            Error::InvalidImage("qcow2: short decompressed cluster".into())
                        })?;
                    chunk.copy_from_slice(plain);
                }
            }
            offset = offset
                .checked_add(take as u64)
                .ok_or_else(|| Error::InvalidImage("qcow2: guest offset overflows".into()))?;
            buf = rest;
        }
        Ok(())
    }

    fn read_virtual(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let (len, size) = (buf.len() as u64, self.size);
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(Error::OutOfBounds { offset, len, size });
        }
        // `data-file-raw`: the data file *is* the disk, readable without
        // the qcow2 metadata, which is how the specification defines it.
        if self.header.data_file_raw()
            && !self.is_encrypted()
            && self.vm_state.is_none()
            && let Some(data) = self.data.as_mut()
        {
            return read_zero_fill(data.as_mut(), offset, buf);
        }
        self.read_mapped(offset, buf, true)
    }
}

/// Per-open inputs that apply to the outermost image only.
#[derive(Default)]
struct Top {
    backing: Option<Box<dyn BlockDevice>>,
    data_file: Option<Box<dyn BlockDevice>>,
    snapshot: Option<String>,
}

fn pick_snapshot(all: Vec<InternalSnapshot>, selector: &str) -> Result<InternalSnapshot> {
    let mut found = all
        .into_iter()
        .filter(|s| s.id == selector || s.name == selector);
    let saved = found.next().ok_or_else(|| {
        Error::InvalidArgument(format!("qcow2: no internal snapshot matching {selector:?}"))
    })?;
    if selector.is_empty() || found.next().is_some() {
        return Err(Error::InvalidArgument(format!(
            "qcow2: supply a unique, nonempty internal snapshot ID or name ({selector:?})"
        )));
    }
    Ok(saved)
}

/// Read and decode the header, re-reading the whole first cluster when
/// there is one so the extension chain is complete.
fn read_header(dev: &mut dyn BlockDevice, dev_len: u64) -> Result<Header> {
    let mut probe = [0u8; 512];
    let n = dev_len.min(512) as usize;
    dev.read_at(0, &mut probe[..n])?;
    let first = Header::decode(&probe[..n])?;
    let cs = first.cluster_size();
    if first.version == VERSION_V1 || cs <= 512 || dev_len < cs {
        return Ok(first);
    }
    let mut head = vec![0u8; cs as usize];
    dev.read_at(0, &mut head)?;
    Header::decode(&head)
}

/// Load an L1 table. Its size is bounded by the device that holds it.
fn load_l1(dev: &mut dyn BlockDevice, dev_len: u64, offset: u64, entries: u32) -> Result<Vec<u64>> {
    let bytes = u64::from(entries) * 8;
    if offset.checked_add(bytes).is_none_or(|end| end > dev_len) {
        return Err(Error::InvalidImage(format!(
            "qcow2: L1 table ({bytes} bytes at {offset:#x}) lies outside the \
             {dev_len}-byte image"
        )));
    }
    let mut raw = vec![0u8; bytes as usize];
    dev.read_at(offset, &mut raw)?;
    Ok(raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&c| u64::from_be_bytes(c))
        .collect())
}

fn backing_name(
    dev: &mut dyn BlockDevice,
    dev_len: u64,
    header: &Header,
) -> Result<Option<String>> {
    let (start, len) = (
        header.backing_file_offset,
        u64::from(header.backing_file_size),
    );
    if start == 0 || len == 0 {
        return Ok(None);
    }
    if len > 1023 || start.checked_add(len).is_none_or(|end| end > dev_len) {
        return Err(Error::InvalidImage(format!(
            "qcow2: backing file name (offset {start}, {len} bytes) is out of bounds"
        )));
    }
    let mut raw = vec![0u8; len as usize];
    dev.read_at(start, &mut raw)?;
    let name = String::from_utf8(raw)
        .map_err(|e| Error::InvalidImage(format!("qcow2: backing file name is not UTF-8: {e}")))?;
    let name = name.trim_end_matches('\0');
    Ok((!name.is_empty()).then(|| name.to_owned()))
}

#[cfg(feature = "qcow2-crypto")]
fn key_cipher(
    dev: &mut dyn BlockDevice,
    header: &Header,
    password: Option<&str>,
) -> Result<Option<super::crypto::Qcow2Crypt>> {
    use super::crypto::{self, Qcow2Crypt};
    if header.crypt_method == header::crypt::NONE {
        return Ok(None);
    }
    let Some(password) = password else {
        return Err(Error::InvalidArgument(format!(
            "qcow2: image is encrypted (crypt_method {}) — open it with a password",
            header.crypt_method
        )));
    };
    if header.crypt_method == header::crypt::AES {
        return Ok(Some(Qcow2Crypt::open_aes(password)?));
    }
    let extent = crypto::crypto_header_extent(header)?.ok_or_else(|| {
        Error::InvalidImage(
            "qcow2: crypt_method says LUKS but no crypto-header extension says where \
             the header is"
                .into(),
        )
    })?;
    Ok(Some(Qcow2Crypt::open_luks_from(dev, extent, password)?))
}

impl Read for Qcow2Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (buf.len() as u64).min(self.size.saturating_sub(self.cursor)) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.read_virtual(self.cursor, &mut buf[..n])
            .map_err(io::Error::other)?;
        self.cursor += n as u64;
        Ok(n)
    }
}

impl Write for Qcow2Reader {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Qcow2Reader is read-only",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for Qcow2Reader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.size.checked_add_signed(n),
            SeekFrom::Current(n) => self.cursor.checked_add_signed(n),
        };
        self.cursor = target.ok_or_else(|| io::Error::other("qcow2: seek out of range"))?;
        Ok(self.cursor)
    }
}

impl BlockDevice for Qcow2Reader {
    fn block_size(&self) -> u32 {
        512
    }

    fn total_size(&self) -> u64 {
        self.size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.read_virtual(offset, buf)
    }

    fn write_at(&mut self, _: u64, _: &[u8]) -> Result<()> {
        Err(Error::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Qcow2Reader is read-only",
        )))
    }

    fn zero_range(&mut self, _: u64, _: u64) -> Result<()> {
        self.write_at(0, &[])
    }
}
