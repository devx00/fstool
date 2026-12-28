//! Read QNX Neutrino image filesystems (IFS) as written by `mkifs`.
//!
//! A bootable image is a boot prefix, a startup header, the startup
//! program and the image filesystem; a non-bootable image is the image
//! filesystem alone (`sys/startup.h` and `sys/image.h`):
//!
//! ```text
//! [boot prefix]                      IPL glue, BIOS/UEFI stub, ELF wrapper, checksum array
//! startup_header   256 bytes         signature 0x00ff7eeb, sizes, flags1
//! startup program                    never compressed
//! startup_trailer  4 (v1) / 68 (v2)  [SHA-512 +] checksum      <- startup_size ends here
//! imagefs                            stored as is, or compressed:
//!     zlib      one gzip stream
//!     LZO, UCL  blocks of at most 64 KiB, each behind a big-endian
//!               16-bit compressed length; a zero length ends the list
//!   then padding to four bytes and a checksum over the compressed bytes
//!                                                              <- stored_size ends here
//! imagefs = image_header "imagefs" | mount point | dirents | file data | image_trailer
//! ```
//!
//! The startup header and the image filesystem each carry their own byte
//! order flag. A v1 trailer makes the 32-bit words of its structure sum to
//! zero; a v2 trailer (QNX 8) puts a SHA-512 of the structure in front of
//! that checksum.
//!
//! The directory is a flat list of entries holding full paths relative to
//! the mount point. Directories that only appear as a prefix of another
//! path are listed with default attributes (mode 0755, owner 0, inode 0).
//! The filesystem root is the image's mount point; see
//! [`QnxIfs::mount_point`].

pub(crate) mod ucl;

use crate::block::BlockDevice;
use crate::compression::{self, Algo};
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use purecrypto::hash::{Digest, Sha512};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Seek, SeekFrom};

use ucl::nrv2b_decompress;

readonly_filesystem!(QnxIfs, "qnx-ifs");

/// `startup_header.signature`, stored in the header's own byte order.
const STARTUP_SIGNATURE: u32 = 0x00ff_7eeb;
const STARTUP_LE: [u8; 4] = STARTUP_SIGNATURE.to_le_bytes();
const STARTUP_BE: [u8; 4] = STARTUP_SIGNATURE.to_be_bytes();
const IMAGE_SIGNATURE: &[u8; 7] = b"imagefs";
/// Size of `struct startup_header`.
const STARTUP_HEADER: usize = 256;
/// Size of `struct image_header` up to its flexible mount point.
const IMAGE_HEADER: usize = 88;
/// Size of `struct image_attr`, the common head of every dirent.
const ATTR: usize = 24;
const TRAILER_V1: u64 = 4;
/// SHA-512 followed by the 32-bit checksum.
const TRAILER_V2: u64 = 68;

/// `startup_header.flags1`: the startup runs with virtual addresses.
pub const STARTUP_FLAGS1_VIRTUAL: u8 = 0x01;
/// `startup_header.flags1`: the header is big-endian.
pub const STARTUP_FLAGS1_BIGENDIAN: u8 = 0x02;
/// `startup_header.flags1`: compression method (an enumeration, not bits).
pub const STARTUP_FLAGS1_COMPRESS_MASK: u8 = 0x1c;
/// `startup_header.flags1`: the startup trailer is a v2 trailer.
pub const STARTUP_FLAGS1_TRAILER_V2: u8 = 0x20;

/// `image_header.flags`: header, dirents and trailer are big-endian.
pub const IMAGE_FLAGS_BIGENDIAN: u8 = 0x01;
/// `image_header.flags`: the image must not be written (ROM/flash).
pub const IMAGE_FLAGS_READONLY: u8 = 0x02;
/// `image_header.flags`: the top bits of dirent inodes are flags.
pub const IMAGE_FLAGS_INO_BITS: u8 = 0x04;
/// `image_header.flags`: dirents are sorted by path.
pub const IMAGE_FLAGS_SORTED: u8 = 0x08;
/// `image_header.flags`: the image trailer is a v2 trailer.
pub const IMAGE_FLAGS_TRAILER_V2: u8 = 0x10;

/// Inode flag: an ELF file that `mkifs` already laid out for execution.
pub const INO_PROCESSED_ELF: u32 = 0x8000_0000;
/// Inode flag: an ELF file whose memory may be reclaimed after one run.
pub const INO_RUNONCE_ELF: u32 = 0x4000_0000;
/// Inode flag: a bootstrap executable.
pub const INO_BOOTSTRAP_EXE: u32 = 0x2000_0000;
const INO_FLAGS: u32 = INO_PROCESSED_ELF | INO_RUNONCE_ELF | INO_BOOTSTRAP_EXE;

const S_IFMT: u32 = 0xf000;
const S_IFIFO: u32 = 0x1000;
const S_IFCHR: u32 = 0x2000;
const S_IFDIR: u32 = 0x4000;
/// QNX special named file.
const S_IFNAM: u32 = 0x5000;
const S_IFBLK: u32 = 0x6000;
const S_IFREG: u32 = 0x8000;
const S_IFLNK: u32 = 0xa000;
const S_IFSOCK: u32 = 0xc000;

/// How far [`probe`] and [`QnxIfs::open`] look for a header, both from the
/// start of the device and after the end of each image.
pub const DEFAULT_SCAN_LIMIT: u64 = 1 << 20;
/// Device bytes fetched per scan step.
const SCAN_CHUNK: usize = 64 * 1024;
/// Longest accepted mount point, with its padding.
const MAX_MOUNT: u32 = 4096;
/// Largest accepted dirent table.
const MAX_DIR_TABLE: u32 = 64 << 20;
/// Largest accepted decompressed image.
const MAX_DECOMPRESSED: u64 = 1 << 30;
/// LZO and UCL images are compressed in blocks of at most this size.
const COMPRESS_BLOCK: usize = 64 * 1024;
/// Deepest accepted path.
const MAX_DEPTH: usize = 256;
/// Most images [`images`] reports.
const MAX_IMAGES: usize = 4096;
/// Longest accepted chain of `..` and name steps in a lookup.
const MAX_LOOKUP: usize = 4096;
const BLOCK_SIZE: u32 = 4096;
const NAME_MAX: u32 = 255;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("qnx-ifs: {reason}"))
}

fn u16_at(buf: &[u8], off: usize, big: bool) -> u16 {
    let mut w = [0; 2];
    if let Some(src) = buf.get(off..off.saturating_add(2)) {
        w.copy_from_slice(src);
    }
    if big {
        u16::from_be_bytes(w)
    } else {
        u16::from_le_bytes(w)
    }
}

fn u32_at(buf: &[u8], off: usize, big: bool) -> u32 {
    let mut w = [0; 4];
    if let Some(src) = buf.get(off..off.saturating_add(4)) {
        w.copy_from_slice(src);
    }
    if big {
        u32::from_be_bytes(w)
    } else {
        u32::from_le_bytes(w)
    }
}

/// Sum of the complete 32-bit words of `buf`.
fn word_sum(buf: &[u8], big: bool) -> u32 {
    buf.chunks_exact(4).fold(0u32, |sum, w| {
        let w = [w[0], w[1], w[2], w[3]];
        sum.wrapping_add(if big {
            u32::from_be_bytes(w)
        } else {
            u32::from_le_bytes(w)
        })
    })
}

/// Bytes up to the first NUL.
fn c_str(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..end]
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Image compression method from `startup_header.flags1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    /// One gzip stream (`mkifs` `compress=1`).
    Zlib,
    /// LZO1X blocks (`compress=2`).
    Lzo,
    /// UCL NRV2B blocks (`compress=3`, the `+compress` default).
    Ucl,
}

/// The startup header in front of a bootable image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupHeader {
    /// Device offset of the header, which is the length of the boot prefix.
    pub offset: u64,
    pub big_endian: bool,
    pub version: u16,
    pub flags1: u8,
    pub flags2: u8,
    pub header_size: u16,
    /// ELF machine number of the target.
    pub machine: u16,
    pub startup_vaddr: u32,
    pub paddr_bias: u32,
    pub image_paddr: u32,
    pub ram_paddr: u32,
    pub ram_size: u32,
    /// Header, startup program and startup trailer.
    pub startup_size: u32,
    /// `startup_size` plus the image filesystem as stored.
    pub stored_size: u32,
    pub imagefs_paddr: u32,
    /// Size of the image filesystem once decompressed.
    pub imagefs_size: u32,
    pub preboot_size: u16,
    /// 64-bit offset added to the address fields (QNX 8); zero before.
    pub addr_off: u64,
    /// The `startup_info*` area.
    pub info: [u32; 48],
}

impl StartupHeader {
    /// Whether the startup trailer carries a SHA-512 (QNX 8).
    pub fn trailer_v2(&self) -> bool {
        self.flags1 & STARTUP_FLAGS1_TRAILER_V2 != 0
    }

    fn trailer_len(&self) -> u64 {
        if self.trailer_v2() {
            TRAILER_V2
        } else {
            TRAILER_V1
        }
    }

    /// Parse and sanity-check a header; `None` when `raw` is not one.
    fn parse(raw: &[u8; STARTUP_HEADER], offset: u64, room: u64) -> Option<Self> {
        let big = match [raw[0], raw[1], raw[2], raw[3]] {
            STARTUP_LE => false,
            STARTUP_BE => true,
            _ => return None,
        };
        let mut info = [0; 48];
        for (i, word) in info.iter_mut().enumerate() {
            *word = u32_at(raw, 64 + i * 4, big);
        }
        let addr_lo = u64::from(u32_at(raw, 56, big));
        let addr_hi = u64::from(u32_at(raw, 60, big));
        let h = Self {
            offset,
            big_endian: big,
            version: u16_at(raw, 4, big),
            flags1: raw[6],
            flags2: raw[7],
            header_size: u16_at(raw, 8, big),
            machine: u16_at(raw, 10, big),
            startup_vaddr: u32_at(raw, 12, big),
            paddr_bias: u32_at(raw, 16, big),
            image_paddr: u32_at(raw, 20, big),
            ram_paddr: u32_at(raw, 24, big),
            ram_size: u32_at(raw, 28, big),
            startup_size: u32_at(raw, 32, big),
            stored_size: u32_at(raw, 36, big),
            imagefs_paddr: u32_at(raw, 40, big),
            imagefs_size: u32_at(raw, 44, big),
            preboot_size: u16_at(raw, 48, big),
            addr_off: if big {
                (addr_lo << 32) | addr_hi
            } else {
                (addr_hi << 32) | addr_lo
            },
            info,
        };
        // The checks `dumpifs` relies on to reject a stray signature: the
        // reserved fields (those QNX 8 did not reuse) are zero. On top of
        // that the flag and the signature must agree on the byte order
        // and the sizes must be possible.
        let zeros = u16_at(raw, 50, big) == 0 && u32_at(raw, 52, big) == 0;
        let sane = zeros
            && (h.flags1 & STARTUP_FLAGS1_BIGENDIAN != 0) == big
            && usize::from(h.header_size) >= STARTUP_HEADER
            && u64::from(h.startup_size) >= u64::from(h.header_size) + h.trailer_len()
            && h.stored_size >= h.startup_size
            && u64::from(h.startup_size) <= room;
        sane.then_some(h)
    }

    fn compression(&self) -> Result<Compression> {
        match (self.flags1 & STARTUP_FLAGS1_COMPRESS_MASK) >> 2 {
            0 => Ok(Compression::None),
            1 => Ok(Compression::Zlib),
            2 => Ok(Compression::Lzo),
            3 => Ok(Compression::Ucl),
            n => Err(Error::Unsupported(format!(
                "qnx-ifs: compression method {n} is not one mkifs defines (1 zlib, 2 LZO, 3 UCL)"
            ))),
        }
    }
}

/// The `imagefs` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageHeader {
    pub flags: u8,
    /// Size from the header to the end of the trailer.
    pub image_size: u32,
    /// Size from the header to the end of the last dirent.
    pub hdr_dir_size: u32,
    /// Offset from the header to the first dirent.
    pub dir_offset: u32,
    /// Inodes of the bootstrap executables; zero when unused.
    pub boot_ino: [u32; 4],
    /// Inode of the boot script; zero when there is none.
    pub script_ino: u32,
    /// Address of the next image filesystem; zero when there is none.
    pub chain_paddr: u32,
    /// Default `_MOUNT_*` flags.
    pub mountflags: u32,
    /// Default mount point; dirent paths are relative to it.
    pub mountpoint: String,
}

impl ImageHeader {
    pub fn big_endian(&self) -> bool {
        self.flags & IMAGE_FLAGS_BIGENDIAN != 0
    }

    /// Whether the image trailer carries a SHA-512 (QNX 8).
    pub fn trailer_v2(&self) -> bool {
        self.flags & IMAGE_FLAGS_TRAILER_V2 != 0
    }

    fn trailer_len(&self) -> u64 {
        if self.trailer_v2() {
            TRAILER_V2
        } else {
            TRAILER_V1
        }
    }
}

/// Where the image filesystem bytes live.
enum Store {
    /// Stored as is at `base`; `len` bytes of the device belong to it.
    Device { base: u64, len: u64 },
    /// Decompressed on open.
    Memory(Vec<u8>),
}

impl Store {
    fn len(&self) -> u64 {
        match self {
            Store::Device { len, .. } => *len,
            Store::Memory(data) => data.len() as u64,
        }
    }

    fn read(&self, dev: &mut dyn BlockDevice, off: u64, buf: &mut [u8]) -> Result<()> {
        let end = off
            .checked_add(buf.len() as u64)
            .filter(|&end| end <= self.len())
            .ok_or_else(|| invalid("read past the end of the image"))?;
        match self {
            Store::Device { base, .. } => dev.read_at(base + off, buf),
            Store::Memory(data) => {
                // In range and within `usize`: bounded by `data.len()`.
                buf.copy_from_slice(&data[off as usize..end as usize]);
                Ok(())
            }
        }
    }

    /// Feed `[start, start + len)` to `f` in bounded pieces whose lengths,
    /// except the last, are multiples of four.
    fn each_chunk(
        &self,
        dev: &mut dyn BlockDevice,
        start: u64,
        len: u64,
        mut f: impl FnMut(&[u8]),
    ) -> Result<()> {
        let mut chunk = vec![0; SCAN_CHUNK.min(len as usize)];
        let mut done = 0;
        while done < len {
            let n = (len - done).min(SCAN_CHUNK as u64) as usize;
            let piece = &mut chunk[..n];
            self.read(dev, start + done, piece)?;
            f(piece);
            done += n as u64;
        }
        Ok(())
    }

    /// Check the trailer that ends the first `len` bytes.
    fn verify(
        &self,
        dev: &mut dyn BlockDevice,
        len: u64,
        big: bool,
        v2: bool,
        what: &str,
    ) -> Result<()> {
        let bad = |kind: &str| invalid(&format!("{what} {kind} mismatch"));
        let trailer = if v2 { TRAILER_V2 } else { TRAILER_V1 };
        let body = len
            .checked_sub(trailer)
            .ok_or_else(|| invalid("structure shorter than its trailer"))?;
        let mut sum = 0u32;
        let mut sha = v2.then(Sha512::new);
        self.each_chunk(dev, 0, body, |piece| {
            sum = sum.wrapping_add(word_sum(piece, big));
            if let Some(sha) = sha.as_mut() {
                sha.update(piece);
            }
        })?;
        let mut tail = [0; TRAILER_V2 as usize];
        let tail = &mut tail[..trailer as usize];
        self.read(dev, body, tail)?;
        let stored = u32_at(tail, tail.len() - 4, big);
        if let Some(sha) = sha {
            if sha.finalize().as_ref() != &tail[..64] {
                return Err(bad("SHA-512"));
            }
            // The published headers do not say whether the checksum spans
            // the digest, so either reading is accepted; the digest is
            // the check that matters.
            let with_digest = sum.wrapping_add(word_sum(&tail[..64], big));
            if sum.wrapping_add(stored) != 0 && with_digest.wrapping_add(stored) != 0 {
                return Err(bad("checksum"));
            }
        } else if sum.wrapping_add(stored) != 0 {
            return Err(bad("checksum"));
        }
        Ok(())
    }
}

/// One image found on a device by [`images`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInfo {
    /// Device offset of the startup header, or of the `imagefs` header of
    /// an image without one.
    pub offset: u64,
    /// Bytes the image occupies on the device (`stored_size`, or
    /// `image_size` without a startup header).
    pub len: u64,
    /// Whether the image starts with a startup header.
    pub bootable: bool,
}

enum Found {
    Startup(Box<StartupHeader>),
    Bare(u64, ImageHeader),
}

impl Found {
    fn info(&self) -> ImageInfo {
        match self {
            Found::Startup(h) => ImageInfo {
                offset: h.offset,
                len: u64::from(h.stored_size),
                bootable: true,
            },
            Found::Bare(offset, h) => ImageInfo {
                offset: *offset,
                len: u64::from(h.image_size),
                bootable: false,
            },
        }
    }
}

/// Read and validate the image header at the start of `store`.
fn read_image_header(store: &Store, dev: &mut dyn BlockDevice) -> Result<ImageHeader> {
    let mut raw = [0; IMAGE_HEADER];
    store.read(dev, 0, &mut raw)?;
    if &raw[..7] != IMAGE_SIGNATURE {
        return Err(invalid("missing imagefs signature"));
    }
    let flags = raw[7];
    let big = flags & IMAGE_FLAGS_BIGENDIAN != 0;
    let mut h = ImageHeader {
        flags,
        image_size: u32_at(&raw, 8, big),
        hdr_dir_size: u32_at(&raw, 12, big),
        dir_offset: u32_at(&raw, 16, big),
        boot_ino: [
            u32_at(&raw, 20, big),
            u32_at(&raw, 24, big),
            u32_at(&raw, 28, big),
            u32_at(&raw, 32, big),
        ],
        script_ino: u32_at(&raw, 36, big),
        chain_paddr: u32_at(&raw, 40, big),
        mountflags: u32_at(&raw, 84, big),
        mountpoint: String::new(),
    };
    if h.dir_offset <= IMAGE_HEADER as u32
        || h.dir_offset > IMAGE_HEADER as u32 + MAX_MOUNT
        || h.hdr_dir_size < h.dir_offset
        || u64::from(h.image_size) < u64::from(h.hdr_dir_size) + h.trailer_len()
    {
        return Err(invalid("inconsistent image header"));
    }
    if u64::from(h.image_size) > store.len() {
        return Err(invalid("image is larger than its device"));
    }
    let mut mount = vec![0; h.dir_offset as usize - IMAGE_HEADER];
    store.read(dev, IMAGE_HEADER as u64, &mut mount)?;
    if !mount.contains(&0) {
        return Err(invalid("unterminated mount point"));
    }
    h.mountpoint = lossy(c_str(&mount));
    Ok(h)
}

/// Find the first startup header (when `startup`) or bare `imagefs` header
/// starting in `[from, from + limit)`.
fn locate(
    dev: &mut dyn BlockDevice,
    from: u64,
    limit: u64,
    startup: bool,
) -> Result<Option<Found>> {
    let total = dev.total_size();
    let end = from.saturating_add(limit).min(total);
    let mut pos = from;
    let mut chunk = vec![0; SCAN_CHUNK + IMAGE_SIGNATURE.len()];
    while pos < end {
        // Read a little past the step so a signature may straddle it.
        let n = (total - pos).min(chunk.len() as u64) as usize;
        let buf = &mut chunk[..n];
        dev.read_at(pos, buf)?;
        let starts = ((end - pos).min(SCAN_CHUNK as u64) as usize).min(n);
        for i in 0..starts {
            let at = pos + i as u64;
            let Some(tail) = buf.get(i..) else { break };
            if startup && (tail.starts_with(&STARTUP_LE) || tail.starts_with(&STARTUP_BE)) {
                if total - at < STARTUP_HEADER as u64 {
                    continue;
                }
                let mut raw = [0; STARTUP_HEADER];
                dev.read_at(at, &mut raw)?;
                if let Some(h) = StartupHeader::parse(&raw, at, total - at) {
                    return Ok(Some(Found::Startup(Box::new(h))));
                }
            } else if tail.starts_with(IMAGE_SIGNATURE) {
                let store = Store::Device {
                    base: at,
                    len: total - at,
                };
                match read_image_header(&store, dev) {
                    Ok(h) => return Ok(Some(Found::Bare(at, h))),
                    Err(Error::InvalidImage(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        pos += SCAN_CHUNK as u64;
    }
    Ok(None)
}

/// Whether an IFS startup header or `imagefs` header starts within the
/// first [`DEFAULT_SCAN_LIMIT`] bytes of the device.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    Ok(locate(dev, 0, DEFAULT_SCAN_LIMIT, true)?.is_some())
}

/// Open the first image on the device; see [`QnxIfs::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<QnxIfs> {
    QnxIfs::open(dev)
}

/// List the images on a device, in order. The search starts at offset 0
/// and resumes after the end of each image; it gives up when no header
/// starts within `scan_limit` bytes.
pub fn images(dev: &mut dyn BlockDevice, scan_limit: u64) -> Result<Vec<ImageInfo>> {
    let total = dev.total_size();
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < total && out.len() < MAX_IMAGES {
        let Some(found) = locate(dev, pos, scan_limit, true)? else {
            break;
        };
        let info = found.info();
        // Headers are at least 88 bytes, so this always advances.
        pos = info
            .offset
            .saturating_add(info.len.max(IMAGE_HEADER as u64));
        out.push(info);
    }
    Ok(out)
}

/// Choices for [`QnxIfs::open_with`].
#[derive(Debug, Clone)]
pub struct Options {
    /// Which image of a dump holding several to open, counting from 0 in
    /// device order (see [`images`]).
    pub image: usize,
    /// Refuse an image whose startup, compressed-data or image trailer
    /// does not match. On by default.
    pub verify_checksums: bool,
    /// How far to look for a header from the start of the device and after
    /// each image. Defaults to [`DEFAULT_SCAN_LIMIT`].
    pub scan_limit: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            image: 0,
            verify_checksums: true,
            scan_limit: DEFAULT_SCAN_LIMIT,
        }
    }
}

enum Body {
    Dir(BTreeMap<Vec<u8>, usize>),
    File {
        offset: u32,
        size: u32,
    },
    Symlink(Vec<u8>),
    /// Device numbers: `dev`, `rdev`.
    Device(u32),
}

struct Node {
    parent: usize,
    kind: EntryKind,
    /// A directory no dirent describes (yet).
    implicit: bool,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u32,
    /// Inode as stored, flag bits included.
    ino: u32,
    /// Inode reported for the node; hard links share one.
    inode: u32,
    nlink: u32,
    body: Body,
}

impl Node {
    fn implicit_dir(parent: usize) -> Self {
        Node {
            parent,
            kind: EntryKind::Dir,
            implicit: true,
            mode: S_IFDIR | 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            ino: 0,
            inode: 0,
            nlink: 2,
            body: Body::Dir(BTreeMap::new()),
        }
    }

    fn attrs(&self) -> FileAttrs {
        let size = match &self.body {
            Body::File { size, .. } => u64::from(*size),
            Body::Symlink(target) => target.len() as u64,
            _ => 0,
        };
        let rdev = match (&self.body, self.kind) {
            (Body::Device(rdev), EntryKind::Char | EntryKind::Block) => {
                // QNX packs a device number as major << 10 | minor;
                // report it in the Linux dev_t layout.
                let (major, minor) = ((rdev >> 10) & 0x3f, rdev & 0x3ff);
                (major << 8) | (minor & 0xff) | ((minor & !0xff) << 12)
            }
            _ => 0,
        };
        FileAttrs {
            kind: self.kind,
            mode: (self.mode & 0o7777) as u16,
            uid: self.uid,
            gid: self.gid,
            size,
            blocks: size.div_ceil(512),
            nlink: self.nlink,
            atime: self.mtime,
            mtime: self.mtime,
            ctime: self.mtime,
            rdev,
            inode: self.inode,
        }
    }
}

/// A resolved path, as the filesystem adapter wants it.
struct Found2 {
    idx: usize,
    attrs: FileAttrs,
}

/// An opened QNX image filesystem.
pub struct QnxIfs {
    startup: Option<StartupHeader>,
    compression: Compression,
    header: ImageHeader,
    store: Store,
    /// Device offset of the `imagefs` header; `None` when it is compressed.
    image_offset: Option<u64>,
    nodes: Vec<Node>,
    script: Option<usize>,
}

impl QnxIfs {
    /// Open the first image on the device: a startup header at offset 0 or
    /// after a boot prefix of at most [`DEFAULT_SCAN_LIMIT`] bytes, or an
    /// `imagefs` header with no startup. Trailers are verified.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open one image of the device as `options` directs.
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let total = dev.total_size();
        let mut pos = 0;
        let mut index = 0;
        loop {
            let found = if pos < total {
                locate(dev, pos, options.scan_limit, true)?
            } else {
                None
            };
            let Some(found) = found else {
                return Err(if index == 0 {
                    invalid("no startup or imagefs header found")
                } else {
                    Error::InvalidArgument(format!(
                        "qnx-ifs: image {} requested, the device holds {index}",
                        options.image
                    ))
                });
            };
            if index == options.image {
                return Self::load(dev, found, &options);
            }
            let info = found.info();
            pos = info
                .offset
                .saturating_add(info.len.max(IMAGE_HEADER as u64));
            index += 1;
        }
    }

    fn load(dev: &mut dyn BlockDevice, found: Found, options: &Options) -> Result<Self> {
        let total = dev.total_size();
        let verify = options.verify_checksums;
        let (startup, compression, store, header) = match found {
            Found::Bare(base, header) => {
                let store = Store::Device {
                    base,
                    len: total - base,
                };
                (None, Compression::None, store, header)
            }
            Found::Startup(h) => {
                let h = *h;
                // `parse` checked that the startup region is on the device.
                let startup_end = h.offset + u64::from(h.startup_size);
                if verify {
                    let region = Store::Device {
                        base: h.offset,
                        len: u64::from(h.startup_size),
                    };
                    region.verify(
                        dev,
                        u64::from(h.startup_size),
                        h.big_endian,
                        h.trailer_v2(),
                        "startup",
                    )?;
                }
                let compression = h.compression()?;
                let stored = u64::from(h.stored_size - h.startup_size);
                let store = if compression == Compression::None {
                    let direct = Store::Device {
                        base: startup_end,
                        len: total - startup_end,
                    };
                    match read_image_header(&direct, dev) {
                        Ok(_) => direct,
                        Err(Error::InvalidImage(_)) => {
                            // `dumpifs` searches on from the end of the
                            // startup; stay inside the stored image.
                            let span = stored.min(options.scan_limit);
                            match locate(dev, startup_end, span, false)? {
                                Some(Found::Bare(base, _)) => Store::Device {
                                    base,
                                    len: total - base,
                                },
                                _ => return Err(invalid("no imagefs header after the startup")),
                            }
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    if stored > total - startup_end {
                        return Err(invalid("compressed image extends past the device"));
                    }
                    let mut packed = vec![0; stored as usize];
                    dev.read_at(startup_end, &mut packed)?;
                    // mkifs pads the compressed data to four bytes and
                    // appends a v1 trailer over it. How a v2 startup
                    // closes compressed data is not published, so only
                    // the v1 form is checked.
                    if verify && !h.trailer_v2() && word_sum(&packed, h.big_endian) != 0 {
                        return Err(invalid("compressed image checksum mismatch"));
                    }
                    Store::Memory(decompress(compression, &packed, h.imagefs_size)?)
                };
                let header = read_image_header(&store, dev)?;
                (Some(h), compression, store, header)
            }
        };
        if verify {
            store.verify(
                dev,
                u64::from(header.image_size),
                header.big_endian(),
                header.trailer_v2(),
                "image",
            )?;
        }
        let image_offset = match &store {
            Store::Device { base, .. } => Some(*base),
            Store::Memory(_) => None,
        };
        let mut fs = Self {
            startup,
            compression,
            header,
            store,
            image_offset,
            nodes: vec![Node::implicit_dir(0)],
            script: None,
        };
        fs.load_directory(dev)?;
        Ok(fs)
    }

    fn load_directory(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let h = &self.header;
        let big = h.big_endian();
        let len = h.hdr_dir_size - h.dir_offset;
        if len > MAX_DIR_TABLE {
            return Err(invalid("directory table too large"));
        }
        let mut table = vec![0; len as usize];
        self.store.read(dev, u64::from(h.dir_offset), &mut table)?;
        let data_end = u64::from(h.image_size) - h.trailer_len();
        let ino_mask = if h.flags & IMAGE_FLAGS_INO_BITS != 0 {
            !INO_FLAGS
        } else {
            !0
        };
        let script_ino = h.script_ino;
        // Files stored at the same place are hard links of each other.
        let mut links: HashMap<(u32, u32), (u32, u32)> = HashMap::new();
        let mut pos = 0usize;
        while let Some(attr) = table.get(pos..pos + ATTR) {
            let size = usize::from(u16_at(attr, 0, big));
            if size == 0 {
                break;
            }
            let ent = match table.get(pos..pos + size) {
                Some(ent) if size >= ATTR => ent,
                _ => return Err(invalid("invalid directory entry")),
            };
            pos += size;
            let ino = u32_at(ent, 4, big);
            if ino == 0 {
                continue;
            }
            let mode = u32_at(ent, 8, big);
            let (kind, path_at) = match mode & S_IFMT {
                S_IFREG => (EntryKind::Regular, 32),
                S_IFDIR => (EntryKind::Dir, 24),
                S_IFLNK => (EntryKind::Symlink, 28),
                S_IFCHR => (EntryKind::Char, 32),
                S_IFBLK => (EntryKind::Block, 32),
                S_IFIFO => (EntryKind::Fifo, 32),
                S_IFSOCK => (EntryKind::Socket, 32),
                S_IFNAM => (EntryKind::Unknown, 32),
                // No layout is defined for other types, so the path
                // cannot be found; `dumpifs` skips them too.
                _ => continue,
            };
            let names = ent
                .get(path_at..)
                .filter(|names| names.contains(&0))
                .ok_or_else(|| invalid("directory entry without a path"))?;
            let path = c_str(names);
            let body = match kind {
                EntryKind::Regular => {
                    let (offset, size) = (u32_at(ent, 24, big), u32_at(ent, 28, big));
                    if u64::from(offset) + u64::from(size) > data_end {
                        return Err(invalid("file body extends past the image"));
                    }
                    if size != 0 {
                        let link = links.entry((offset, size)).or_insert((ino & ino_mask, 0));
                        link.1 += 1;
                    }
                    Body::File { offset, size }
                }
                EntryKind::Dir => Body::Dir(BTreeMap::new()),
                EntryKind::Symlink => {
                    // The target follows the path, at `sym_offset` from
                    // the start of the path.
                    let at = usize::from(u16_at(ent, 24, big));
                    let len = usize::from(u16_at(ent, 26, big));
                    let target = names
                        .get(at..at + len)
                        .ok_or_else(|| invalid("symbolic link target outside its entry"))?;
                    Body::Symlink(c_str(target).to_vec())
                }
                _ => Body::Device(u32_at(ent, 28, big)),
            };
            let node = Node {
                parent: 0,
                kind,
                implicit: false,
                mode,
                uid: u32_at(ent, 16, big),
                gid: u32_at(ent, 12, big),
                mtime: u32_at(ent, 20, big),
                ino,
                inode: ino & ino_mask,
                nlink: 1,
                body,
            };
            if let Some(idx) = self.insert(path, node)?
                && kind == EntryKind::Regular
                && script_ino != 0
                && ino == script_ino
                && self.script.is_none()
            {
                self.script = Some(idx);
            }
        }
        // Link counts: hard links share the first entry's inode; a
        // directory has two links plus one per subdirectory.
        for i in 0..self.nodes.len() {
            let subdirs = match &self.nodes[i].body {
                Body::Dir(children) => Some(
                    children
                        .values()
                        .filter(|&&c| self.nodes.get(c).is_some_and(|n| n.kind == EntryKind::Dir))
                        .count(),
                ),
                _ => None,
            };
            let node = &mut self.nodes[i];
            match (&node.body, subdirs) {
                (_, Some(subdirs)) => node.nlink = 2 + subdirs as u32,
                (Body::File { offset, size }, _) => {
                    if let Some(&(inode, count)) = links.get(&(*offset, *size)) {
                        node.inode = inode;
                        node.nlink = count;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Add `node` at `path`, creating the directories above it. Returns
    /// the node's index, or `None` for a path that is already taken (the
    /// first entry wins, as it does for the QNX path lookup).
    fn insert(&mut self, path: &[u8], mut node: Node) -> Result<Option<usize>> {
        let mut parts: Vec<&[u8]> = Vec::new();
        for part in path.split(|&b| b == b'/') {
            match part {
                b"" | b"." => {}
                b".." => return Err(invalid("directory entry path contains ..")),
                _ => parts.push(part),
            }
        }
        if parts.len() > MAX_DEPTH {
            return Err(invalid("directory entry path too deep"));
        }
        let mut cur = 0usize;
        let last = parts.len().saturating_sub(1);
        for (i, part) in parts.iter().enumerate() {
            let next = self.nodes.len();
            let Some(Node {
                body: Body::Dir(children),
                ..
            }) = self.nodes.get_mut(cur)
            else {
                return Err(invalid("directory entry below a non-directory"));
            };
            match children.get(*part) {
                Some(&idx) if i < last => cur = idx,
                Some(&idx) => return self.fill(idx, node),
                None => {
                    children.insert(part.to_vec(), next);
                    if i < last {
                        self.nodes.push(Node::implicit_dir(cur));
                        cur = next;
                    } else {
                        node.parent = cur;
                        self.nodes.push(node);
                        return Ok(Some(next));
                    }
                }
            }
        }
        // An empty path is the root dirent.
        self.fill(0, node)
    }

    /// Give an implicit directory the attributes of its dirent.
    fn fill(&mut self, idx: usize, node: Node) -> Result<Option<usize>> {
        let Some(old) = self.nodes.get_mut(idx) else {
            return Ok(None);
        };
        if !old.implicit || node.kind != EntryKind::Dir {
            if idx == 0 && node.kind != EntryKind::Dir {
                return Err(invalid("root entry is not a directory"));
            }
            return Ok(None);
        }
        old.implicit = false;
        old.mode = node.mode;
        old.uid = node.uid;
        old.gid = node.gid;
        old.mtime = node.mtime;
        old.ino = node.ino;
        old.inode = node.inode;
        Ok(Some(idx))
    }

    /// The startup header; `None` for an image without one.
    pub fn startup_header(&self) -> Option<&StartupHeader> {
        self.startup.as_ref()
    }

    /// The `imagefs` header.
    pub fn image_header(&self) -> &ImageHeader {
        &self.header
    }

    /// How the image filesystem is stored.
    pub fn compression(&self) -> Compression {
        self.compression
    }

    /// Default mount point of the image (`/` for a boot image, whose
    /// files then sit under `proc/boot`). Paths of this filesystem are
    /// relative to it.
    pub fn mount_point(&self) -> &str {
        &self.header.mountpoint
    }

    /// Device offset of the `imagefs` header, or `None` when the image is
    /// compressed.
    pub fn image_offset(&self) -> Option<u64> {
        self.image_offset
    }

    /// The startup program: the bytes between the startup header and the
    /// startup trailer. `None` for an image without a startup header.
    pub fn startup(&self, dev: &mut dyn BlockDevice) -> Result<Option<Vec<u8>>> {
        let Some(h) = &self.startup else {
            return Ok(None);
        };
        // `parse` guarantees header + trailer fit in `startup_size`, and
        // that the whole region is on the device.
        let len = u64::from(h.startup_size) - u64::from(h.header_size) - h.trailer_len();
        let mut blob = vec![0; len as usize];
        dev.read_at(h.offset + u64::from(h.header_size), &mut blob)?;
        Ok(Some(blob))
    }

    /// Path of the boot script, when the image has one.
    pub fn boot_script_path(&self) -> Option<String> {
        self.script.map(|idx| self.path_of(idx))
    }

    /// The compiled boot script (`script_ino`), as stored; see
    /// [`parse_script`]. `None` when the image has none.
    pub fn boot_script(&self, dev: &mut dyn BlockDevice) -> Result<Option<Vec<u8>>> {
        let Some(Body::File { offset, size }) =
            self.script.and_then(|i| self.nodes.get(i)).map(|n| &n.body)
        else {
            return Ok(None);
        };
        // Within the image, hence within the device: checked on open.
        let mut data = vec![0; *size as usize];
        self.store.read(dev, u64::from(*offset), &mut data)?;
        Ok(Some(data))
    }

    /// Paths of the bootstrap executables named by the header's boot
    /// inode list, in list order.
    pub fn boot_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for ino in self.header.boot_ino {
            if ino == 0 {
                continue;
            }
            let hit = self
                .nodes
                .iter()
                .position(|n| !n.implicit && n.ino == ino && n.kind == EntryKind::Regular);
            if let Some(idx) = hit {
                out.push(self.path_of(idx));
            }
        }
        out
    }

    /// The `INO_*` flag bits of the entry at `path`; zero when the image
    /// does not use them.
    pub fn inode_flags(&self, path: &str) -> Result<u32> {
        let node = self.node(self.resolve(path)?)?;
        Ok(if self.header.flags & IMAGE_FLAGS_INO_BITS != 0 {
            node.ino & INO_FLAGS
        } else {
            0
        })
    }

    fn path_of(&self, mut idx: usize) -> String {
        let mut parts = Vec::new();
        // Parents always precede their children in `nodes`.
        while idx != 0 {
            let Some(node) = self.nodes.get(idx) else {
                break;
            };
            if let Some(Node {
                body: Body::Dir(children),
                ..
            }) = self.nodes.get(node.parent)
                && let Some((name, _)) = children.iter().find(|&(_, &c)| c == idx)
            {
                parts.push(lossy(name));
            }
            if node.parent >= idx {
                break;
            }
            idx = node.parent;
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }

    fn stats(&self) -> crate::fs::StatFs {
        crate::fs::StatFs {
            block_size: BLOCK_SIZE,
            blocks: u64::from(self.header.image_size).div_ceil(u64::from(BLOCK_SIZE)),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: self.nodes.len() as u64,
            inodes_free: 0,
            name_max: NAME_MAX,
        }
    }

    fn node(&self, idx: usize) -> Result<&Node> {
        self.nodes
            .get(idx)
            .ok_or_else(|| invalid("dangling directory entry"))
    }

    /// Resolve a path to a node index. Symbolic links are not followed.
    fn resolve(&self, path: &str) -> Result<usize> {
        let mut cur = 0usize;
        for part in path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .take(MAX_LOOKUP)
        {
            let node = self.node(cur)?;
            let Body::Dir(children) = &node.body else {
                return Err(Error::InvalidArgument(format!(
                    "qnx-ifs: not a directory in {path:?}"
                )));
            };
            cur = if part == ".." {
                node.parent
            } else {
                *children
                    .get(part.as_bytes())
                    .ok_or_else(|| Error::InvalidArgument(format!("qnx-ifs: missing {path:?}")))?
            };
        }
        Ok(cur)
    }

    fn lookup(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Found2> {
        let idx = self.resolve(path)?;
        Ok(Found2 {
            idx,
            attrs: self.node(idx)?.attrs(),
        })
    }

    /// List children and their metadata, sorted by name.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let Body::Dir(children) = &self.node(dir.idx)?.body else {
            return Err(Error::InvalidArgument("qnx-ifs: not a directory".into()));
        };
        let mut entries = Vec::with_capacity(children.len());
        for (name, &idx) in children {
            let a = self.node(idx)?.attrs();
            entries.push(DirEntry {
                name: lossy(name),
                kind: a.kind,
                inode: a.inode,
                size: if a.kind == EntryKind::Regular {
                    a.size
                } else {
                    0
                },
            });
        }
        Ok(entries)
    }

    /// Open a streaming, seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &'a self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let Body::File { offset, size } = self.node(self.resolve(path)?)?.body else {
            return Err(Error::InvalidArgument(
                "qnx-ifs: expected a regular file".into(),
            ));
        };
        let (offset, len) = (u64::from(offset), u64::from(size));
        // `offset + size` was checked against the image size on open.
        let src = match &self.store {
            Store::Device { base, .. } => Source::Device(dev, base + offset),
            Store::Memory(data) => Source::Memory(
                data.get(offset as usize..(offset + len) as usize)
                    .ok_or_else(|| invalid("file body extends past the image"))?,
            ),
        };
        Ok(FileReader { src, len, pos: 0 })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let Body::Symlink(target) = &self.node(self.resolve(path)?)?.body else {
            return Err(Error::InvalidArgument(
                "qnx-ifs: expected a symbolic link".into(),
            ));
        };
        String::from_utf8(target.clone())
            .map_err(|_| Error::Unsupported("qnx-ifs: non-UTF-8 symbolic link".into()))
    }
}

/// Decompress the stored image. `declared` is `imagefs_size`, which bounds
/// the output; zero (not filled in) falls back to a fixed limit.
fn decompress(method: Compression, packed: &[u8], declared: u32) -> Result<Vec<u8>> {
    let cap = match u64::from(declared) {
        0 => MAX_DECOMPRESSED,
        n if n > MAX_DECOMPRESSED => {
            return Err(Error::Unsupported(format!(
                "qnx-ifs: compressed image of {n} bytes exceeds the {MAX_DECOMPRESSED} byte limit"
            )));
        }
        n => n,
    } as usize;
    if method == Compression::Zlib {
        // gzip ends itself; the padding and trailer behind it are ignored.
        return compression::decompress(Algo::Gzip, packed, cap);
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let len = usize::from(u16_at(
            packed
                .get(pos..pos + 2)
                .ok_or_else(|| invalid("compressed image is not terminated"))?,
            0,
            true,
        ));
        pos += 2;
        if len == 0 {
            break;
        }
        let block = packed
            .get(pos..pos + len)
            .ok_or_else(|| invalid("compressed block extends past the image"))?;
        pos += len;
        let room = (cap - out.len()).min(COMPRESS_BLOCK);
        let plain = match method {
            Compression::Lzo => compression::decompress(Algo::Lzo, block, room)?,
            _ => nrv2b_decompress(block, room)?,
        };
        if plain.len() > room {
            return Err(invalid("compressed image larger than declared"));
        }
        out.extend_from_slice(&plain);
    }
    Ok(out)
}

/// One command of a compiled boot script (`union script_cmd`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptCommand {
    /// Run a program.
    External {
        /// Path of the executable.
        command: String,
        /// Arguments, `argv[0]` first.
        args: Vec<String>,
        env: Vec<String>,
        cpu: u8,
        /// `SCRIPT_FLAGS_*`: 0x01 extsched, 0x02 session, 0x04 sched set,
        /// 0x08 cpu set, 0x20 background, 0x40 kdebug.
        flags: u8,
        /// Extended scheduler bytes (APS partition id first).
        extsched: [u8; 2],
        /// 0 no change, 1 FIFO, 2 round robin, 3 other.
        policy: u8,
        priority: u8,
    },
    /// Wait for a path to appear; `checks` are 100 ms polls.
    Waitfor {
        path: String,
        checks: u16,
    },
    /// Reopen stdin/stdout/stderr on a path, waiting like `Waitfor`.
    Reopen {
        path: String,
        checks: u16,
    },
    DisplayMsg(String),
    ProcmgrSymlink {
        src: String,
        dest: String,
    },
    /// Create or join an adaptive partition.
    ExtschedAps {
        parent: u8,
        budget: u8,
        critical: u16,
        id: u8,
        name: String,
    },
    /// A command type this reader does not know, with its payload.
    Unknown {
        kind: u8,
        data: Vec<u8>,
    },
}

/// Decode a compiled boot script as returned by [`QnxIfs::boot_script`].
/// Decoding stops at the terminating empty command or at the first
/// command that does not fit.
pub fn parse_script(script: &[u8]) -> Vec<ScriptCommand> {
    let text = |b: &[u8]| lossy(c_str(b));
    let byte = |b: &[u8], i: usize| b.get(i).copied().unwrap_or(0);
    let mut out = Vec::new();
    let mut rest = script;
    while let Some(head) = rest.get(..4) {
        let size = usize::from(head[0]) | (usize::from(head[1]) << 8);
        let Some(cmd) = rest.get(..size).filter(|_| size >= 4) else {
            break;
        };
        rest = &rest[size..];
        let body = &cmd[4..];
        out.push(match head[2] {
            0 => {
                let mut strings = body.get(8..).unwrap_or(&[]).split(|&b| b == 0).map(lossy);
                let command = strings.next().unwrap_or_default();
                let args = strings.by_ref().take(usize::from(byte(body, 6))).collect();
                let env = strings.take(usize::from(byte(body, 7))).collect();
                ScriptCommand::External {
                    command,
                    args,
                    env,
                    cpu: byte(body, 0),
                    flags: byte(body, 1),
                    extsched: [byte(body, 2), byte(body, 3)],
                    policy: byte(body, 4),
                    priority: byte(body, 5),
                }
            }
            kind @ (1 | 2) => {
                let checks = u16::from(byte(body, 0)) | (u16::from(byte(body, 1)) << 8);
                let path = text(body.get(2..).unwrap_or(&[]));
                if kind == 1 {
                    ScriptCommand::Waitfor { path, checks }
                } else {
                    ScriptCommand::Reopen { path, checks }
                }
            }
            3 => ScriptCommand::DisplayMsg(text(body)),
            4 => {
                let mut strings = body.split(|&b| b == 0).map(lossy);
                ScriptCommand::ProcmgrSymlink {
                    src: strings.next().unwrap_or_default(),
                    dest: strings.next().unwrap_or_default(),
                }
            }
            5 => ScriptCommand::ExtschedAps {
                parent: byte(body, 0),
                budget: byte(body, 1),
                critical: u16::from(byte(body, 2)) | (u16::from(byte(body, 3)) << 8),
                id: byte(body, 4),
                name: text(body.get(5..).unwrap_or(&[])),
            },
            kind => ScriptCommand::Unknown {
                kind,
                data: body.to_vec(),
            },
        });
    }
    out
}

enum Source<'a> {
    /// Device and the device offset of the file body.
    Device(&'a mut dyn BlockDevice, u64),
    /// The file body inside a decompressed image.
    Memory(&'a [u8]),
}

/// A seekable IFS file. Bodies are contiguous: on the device for a plain
/// image, in the decompressed copy for a compressed one.
pub struct FileReader<'a> {
    src: Source<'a>,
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
        if n > 0 {
            match &mut self.src {
                Source::Device(dev, start) => dev
                    .read_at(*start + self.pos, &mut buf[..n])
                    .map_err(io::Error::other)?,
                // `pos + n <= len == data.len()`.
                Source::Memory(data) => {
                    buf[..n].copy_from_slice(&data[self.pos as usize..self.pos as usize + n]);
                }
            }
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
            SeekFrom::End(x) => i128::from(self.len) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "qnx-ifs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
