//! Read-only Windows Imaging (WIM / ESD / SWM) reader.
//!
//! Supported: WIM versions 0x10D00 and 0xE00 (solid resources, "ESD");
//! stored, XPRESS, LZX and LZMS resources of every chunk size; pipable
//! WIMs; split WIMs; multi-image files; per-image metadata (security
//! descriptors, directory tree, alternate data streams, reparse points,
//! hard links, short names, timestamps, attributes, wimlib's UNIX data and
//! extended attributes); the XML data; the integrity table and per-blob
//! SHA-1 verification.
//!
//! # Layout
//!
//! By default every image is a top-level directory named by its 1-based
//! index (`/1`, `/2`, ...), also when the file holds a single image;
//! [`Wim::images`] gives their names. [`Options::image`] instead exposes
//! one image as the root.
//!
//! # Split WIMs
//!
//! Open any part and pass the remaining ones, in any order, as
//! [`Options::parts`]. The part numbered 1 holds the image metadata and
//! must be among them. Data that lives in a part that was not supplied
//! fails to read with an error naming the problem; the tree still lists.
//!
//! # Mapping
//!
//! Symbolic links and junctions read as symlinks, with the NT target
//! turned into a POSIX path. Mode, owner and device numbers come from
//! wimlib's UNIX data when the image has it and are synthesised otherwise.
//! `mtime` is the last write time, `atime` the last access time, and
//! `ctime` the last write time too, WIM having no change time; the creation
//! time is in the `user.ntfs.times.raw` xattr. Windows metadata is exposed
//! through the same xattr names the NTFS driver uses, see [`xattr_keys`].
//! An EFS-encrypted file reads as its raw encrypted (EFSRPC) stream.
//!
//! # Limits
//!
//! A compressed resource is decoded one chunk at a time and only the most
//! recent chunk is kept, so memory use is bounded by
//! [`Options::max_chunk_size`] however large a solid resource is. Image
//! metadata is held decoded and bounded by [`Options::max_metadata_size`].
//! Encrypted ESD files are detected and refused.

mod huff;
mod lzms;
mod lzx;
mod meta;
mod resource;
mod xml;
mod xpress;

/// Decode a WOF file-provider chunk with the same XPRESS-Huffman or LZX
/// implementations used for WIM resources.
#[doc(hidden)]
pub(crate) fn decode_wof_chunk(lzx: bool, input: &[u8], output: &mut [u8]) -> Result<()> {
    let result = if lzx {
        lzx::decompress(input, output, 1 << 15)
    } else {
        xpress::decompress(input, output)
    };
    result.map_err(|e| Error::InvalidImage(format!("wim: invalid WOF chunk: {e}")))
}

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, StatFs, XattrPair};
use crate::{Error, Result};
use meta::{Image, Node, StreamKind, ZERO_HASH};
use purecrypto::hash::{Digest, Sha1};
use resource::{ChunkCache, Devices, Header, Layout, Res, ResHdr, invalid};
use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

pub use resource::Compression;
pub use xml::ImageInfo;

readonly_filesystem!(Wim, "wim", xattrs);

/// Extended attribute names, identical to those of the NTFS driver.
pub mod xattr_keys {
    /// File attributes (32-bit LE).
    pub const DOS_ATTRS: &str = "user.ntfs.dos_attrs";
    /// Object id (the raw object id item, 16 to 64 bytes).
    pub const OBJECT_ID: &str = "user.ntfs.object_id";
    /// Reparse tag (LE u32), data length (LE u16), reserved (LE u16) and the
    /// reparse data: a complete `REPARSE_DATA_BUFFER`.
    pub const REPARSE: &str = "user.ntfs.reparse";
    /// Alternate data streams; the full key is `user.ntfs.ads.<name>`.
    pub const ADS_PREFIX: &str = "user.ntfs.ads.";
    /// Self-relative security descriptor.
    pub const SECURITY: &str = "system.ntfs_security";
    /// Short (8.3) name, UTF-16LE.
    pub const SHORT_NAME: &str = "user.ntfs.short_name";
    /// Four FILETIMEs, LE: creation, last write, last write, last access.
    pub const TIMES_RAW: &str = "user.ntfs.times.raw";
}

/// Alternate data streams up to this size appear as xattrs; any stream can
/// be read with [`Wim::open_stream_reader`].
pub const ADS_XATTR_LIMIT: u64 = 16 << 20;

const BLOB_ENTRY: usize = 50;
const XML_LIMIT: u64 = 64 << 20;
const BLOB_TABLE_LIMIT: u64 = 1 << 30;
const REPARSE_LIMIT: u64 = 64 << 10;
const HASH_BUF: usize = 1 << 20;
const BLOCK: u64 = 4096;

/// Inputs the image itself cannot supply.
pub struct Options {
    /// Expose only this image (1-based) as the root. `None` exposes every
    /// image as a top-level directory named by its index.
    pub image: Option<u32>,
    /// The other parts of a split WIM, in any order.
    pub parts: Vec<Box<dyn BlockDevice>>,
    /// Largest chunk the reader will decode, which bounds its working
    /// memory to about twice this. The default, 64 MiB, is the largest
    /// chunk Windows itself produces; the format allows up to 1 GiB.
    pub max_chunk_size: u32,
    /// Largest decoded metadata resource (one image's directory tree).
    pub max_metadata_size: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            image: None,
            parts: Vec::new(),
            max_chunk_size: 64 << 20,
            max_metadata_size: 512 << 20,
        }
    }
}

/// Facts from the WIM header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// 0x10D00, or 0xE00 for files with solid resources.
    pub version: u32,
    /// Raw header flags.
    pub flags: u32,
    /// Compression of non-solid resources.
    pub compression: Compression,
    /// Chunk size of non-solid resources.
    pub chunk_size: u32,
    pub guid: [u8; 16],
    /// Number of this part within a split WIM (1 when not split).
    pub part_number: u16,
    pub total_parts: u16,
    pub image_count: u32,
    /// 1-based index of the bootable image, 0 for none.
    pub boot_index: u32,
    /// Written in wimlib's pipable layout.
    pub pipable: bool,
    /// Has solid resources (blobs packed and compressed together).
    pub solid: bool,
    pub has_integrity_table: bool,
    /// An encrypted ESD: its contents cannot be read.
    pub encrypted: bool,
}

/// Result of [`Wim::verify_integrity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    /// The file has no integrity table.
    Absent,
    /// Every chunk matches its SHA-1.
    Ok,
    /// The chunk with this index does not match.
    Corrupt { chunk: u32 },
}

/// Result of [`Wim::verify_blobs`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlobVerification {
    /// Blobs (file contents and image metadata) checked.
    pub blobs: u64,
    /// Their total uncompressed size.
    pub bytes: u64,
    /// SHA-1 of every blob that could not be decoded or does not hash to
    /// its name.
    pub corrupt: Vec<[u8; 20]>,
}

/// One data stream of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamInfo {
    /// Empty for the file's contents, otherwise the alternate stream name.
    pub name: String,
    pub size: u64,
    /// All zero for an empty stream.
    pub sha1: [u8; 20],
}

/// A resolved path.
#[derive(Debug, Clone, Copy)]
pub struct Entry {
    pub attrs: FileAttrs,
    /// 1-based image the path is in; 0 for the directory of images.
    pub image: u32,
    /// Windows file attributes.
    pub attributes: u32,
    /// Reparse tag, 0 unless the file is a reparse point.
    pub reparse_tag: u32,
    /// FILETIMEs (100 ns since 1601).
    pub creation_time: u64,
    pub last_write_time: u64,
    pub last_access_time: u64,
    /// Index of the security descriptor, negative for none.
    pub security_id: i32,
    pub hard_link_group: u64,
}

#[derive(Clone, Copy)]
enum Loc {
    Plain(Res),
    /// In solid resource `res`, `offset` bytes into its uncompressed data.
    Solid {
        res: u32,
        offset: u64,
    },
}

#[derive(Clone, Copy)]
struct Blob {
    loc: Loc,
    size: u64,
}

/// Where the bytes of a blob are: resource, offset within it, length.
type Extent = (Res, u64, u64);

struct Metadata {
    res: Res,
    hash: [u8; 20],
    /// Inode number of the image's root; its other files follow.
    inode_base: u32,
}

#[derive(Clone, Copy)]
enum Target {
    /// The directory of images.
    Top,
    Node {
        image: usize,
        node: u32,
    },
}

/// An open WIM file.
pub struct Wim {
    info: Info,
    images: Vec<ImageInfo>,
    xml: String,
    parts: Vec<Box<dyn BlockDevice>>,
    blob_table: ResHdr,
    integrity: ResHdr,
    header_layout: (Compression, u32, bool),
    blobs: HashMap<[u8; 20], Blob>,
    solids: Vec<Res>,
    metadata: Vec<Metadata>,
    select: Option<usize>,
    cache: ChunkCache,
    /// Most recently used images, last is newest.
    loaded: Vec<(usize, Arc<Image>)>,
    max_metadata: u64,
    stats: StatFs,
}

/// Whether the device starts with a WIM header (any part, pipable or not).
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < resource::HEADER_SIZE {
        return Ok(false);
    }
    let mut b = [0u8; 12];
    dev.read_at(0, &mut b)?;
    Ok(
        (b[..8] == resource::MAGIC[..] || b[..8] == resource::PIPABLE_MAGIC[..])
            && b[8..] == (resource::HEADER_SIZE as u32).to_le_bytes(),
    )
}

/// Open with default [`Options`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Wim> {
    Wim::open(dev)
}

/// Open with explicit [`Options`].
pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Wim> {
    Wim::open_with(dev, options)
}

/// Read the header and XML data only. Unlike [`open`] this succeeds on an
/// encrypted ESD and reports it in [`Info::encrypted`].
pub fn inspect(dev: &mut dyn BlockDevice) -> Result<Info> {
    let h = header(dev)?;
    let limit = Options::default().max_chunk_size;
    let mut cache = ChunkCache::new(limit);
    let mut devs = Devices {
        primary: dev,
        extra: &mut [],
    };
    let (_, parsed) = read_xml(&mut devs, &mut cache, &h)?;
    let mut info = info_of(&h, parsed.encrypted);
    // Best effort: the blob table says whether there are solid resources.
    let mut solids = Vec::new();
    let _ = load_blob_table(
        &mut devs,
        &mut cache,
        &h,
        0,
        None,
        &mut HashMap::new(),
        &mut solids,
    );
    info.solid = !solids.is_empty();
    Ok(info)
}

fn header(dev: &mut dyn BlockDevice) -> Result<Header> {
    let h = resource::read_header(dev)?.ok_or_else(|| invalid("not a WIM file"))?;
    if h.version != resource::VERSION_DEFAULT && h.version != resource::VERSION_SOLID {
        return Err(Error::Unsupported(format!(
            "wim: unknown format version {:#x}",
            h.version
        )));
    }
    Ok(h)
}

fn info_of(h: &Header, encrypted: bool) -> Info {
    Info {
        version: h.version,
        flags: h.flags,
        compression: h.compression,
        chunk_size: h.chunk_size,
        guid: h.guid,
        part_number: h.part_number,
        total_parts: h.total_parts,
        image_count: h.image_count,
        boot_index: h.boot_index,
        pipable: h.pipable,
        solid: false,
        has_integrity_table: h.integrity.size != 0,
        encrypted,
    }
}

fn read_xml(
    devs: &mut Devices<'_>,
    cache: &mut ChunkCache,
    h: &Header,
) -> Result<(String, xml::Parsed)> {
    if h.xml.size == 0 {
        return Ok((String::new(), xml::Parsed::default()));
    }
    let res = Res::plain(h, 0, &h.xml, cache.max_chunk)?;
    let raw = cache.read_all(devs, &res, XML_LIMIT, "XML data")?;
    let text = xml::decode(&raw);
    let parsed = xml::parse(&text);
    Ok((text, parsed))
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    digest(h)
}

fn digest(h: Sha1) -> [u8; 20] {
    let mut out = [0u8; 20];
    let d = h.finalize();
    let d = d.as_ref();
    if d.len() == 20 {
        out.copy_from_slice(d);
    }
    out
}

fn hex(hash: &[u8; 20]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// FILETIME to seconds since 1970, clamped to the `u32` range.
fn unix_time(filetime: u64) -> u32 {
    (filetime / 10_000_000)
        .saturating_sub(11_644_473_600)
        .min(u64::from(u32::MAX)) as u32
}

fn not_found(path: &str) -> Error {
    Error::InvalidArgument(format!("wim: no such entry: {path:?}"))
}

/// POSIX rendering of the target in symlink or junction reparse data
/// (which is stored without the 8-byte reparse header).
fn link_target(tag: u32, data: &[u8]) -> Result<String> {
    let symlink = tag == meta::REPARSE_TAG_SYMLINK;
    let header: usize = if symlink { 12 } else { 8 };
    let sub_off = usize::from(resource::le16(data, 0)?);
    let sub_len = usize::from(resource::le16(data, 2)?);
    let relative = symlink && resource::le32(data, 8)? & 1 != 0;
    let raw = header
        .checked_add(sub_off)
        .and_then(|s| data.get(s..s.checked_add(sub_len)?))
        .ok_or_else(|| invalid("link target outside its reparse data"))?;
    let name: String = char::decode_utf16(
        raw.chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]])),
    )
    .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
    .collect();
    if name.contains('\0') {
        return Err(invalid("NUL in link target"));
    }
    let mut s = name.as_str();
    let mut absolute = false;
    if !relative {
        // "\??\C:\dir" and "\dir" both name a path from the volume root.
        if let Some(rest) = s
            .strip_prefix("\\??\\")
            .or_else(|| s.strip_prefix("\\\\?\\"))
        {
            s = rest;
            absolute = true;
        }
        let b = s.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            s = &s[2..];
            absolute = true;
        }
        if s.starts_with('\\') {
            absolute = true;
        }
    }
    let mut out = s.replace('\\', "/");
    if absolute && !out.starts_with('/') {
        out.insert(0, '/');
    }
    Ok(out)
}

impl Wim {
    /// Open with default [`Options`].
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open with explicit [`Options`].
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let Options {
            image,
            mut parts,
            max_chunk_size,
            max_metadata_size,
        } = options;
        let mut headers = vec![header(dev)?];
        if parts.len() >= usize::from(u16::MAX) {
            return Err(Error::InvalidArgument("wim: too many parts".into()));
        }
        for p in &mut parts {
            let h = header(&mut **p)
                .map_err(|e| Error::InvalidArgument(format!("wim: extra part is unusable: {e}")))?;
            if h.guid != headers[0].guid {
                return Err(Error::InvalidArgument(
                    "wim: extra part belongs to a different WIM".into(),
                ));
            }
            headers.push(h);
        }
        for h in &headers {
            if h.compression != Compression::None {
                resource::check_chunk_size(h.compression, h.chunk_size, max_chunk_size)?;
            }
        }
        let mut cache = ChunkCache::new(max_chunk_size);
        let mut devs = Devices {
            primary: dev,
            extra: &mut parts,
        };
        let (xml_text, parsed) = read_xml(&mut devs, &mut cache, &headers[0])?;
        if parsed.encrypted {
            return Err(Error::Unsupported(
                "wim: encrypted ESD (the XML data has an ESD/ENCRYPTED element); \
                 its resources cannot be read without the key"
                    .into(),
            ));
        }

        let mut blobs = HashMap::new();
        let mut solids = Vec::new();
        let mut metadata: Vec<(Res, [u8; 20])> = Vec::new();
        let mut image_count = 0;
        let mut have_first_part = false;
        for (d, h) in headers.iter().enumerate() {
            let first_part = h.part_number == 1 && !have_first_part;
            if first_part {
                have_first_part = true;
                image_count = h.image_count as usize;
            }
            load_blob_table(
                &mut devs,
                &mut cache,
                h,
                d as u16,
                first_part.then_some(&mut metadata),
                &mut blobs,
                &mut solids,
            )?;
        }
        let h = &headers[0];
        if !have_first_part {
            return Err(Error::InvalidArgument(format!(
                "wim: this is part {} of {} of a split WIM; the image metadata is in part 1, \
                 which must be the device opened or one of Options::parts",
                h.part_number, h.total_parts
            )));
        }
        metadata.truncate(image_count);
        let image_count = metadata.len();
        let select = match image {
            None => None,
            Some(n) if n >= 1 && n as usize <= image_count => Some(n as usize - 1),
            Some(n) => {
                return Err(Error::InvalidArgument(format!(
                    "wim: image {n} does not exist; the file has {image_count} image(s)"
                )));
            }
        };

        // Inode numbers: 1 is the directory of images, then each image owns
        // a range large enough for every entry its metadata could hold. No
        // inode numbers are reported if that does not fit 32 bits.
        let mut next = 2u64;
        let mut bases = Vec::with_capacity(image_count);
        for (res, _) in &metadata {
            bases.push(next);
            next = next.saturating_add(res.usize / 104 + 2);
        }
        let fits = next <= u64::from(u32::MAX);
        let metadata: Vec<Metadata> = metadata
            .into_iter()
            .zip(bases)
            .map(|((res, hash), base)| Metadata {
                res,
                hash,
                inode_base: if fits { base as u32 } else { 0 },
            })
            .collect();

        let images = (1..=image_count as u32)
            .map(|index| {
                parsed
                    .images
                    .iter()
                    .find(|i| i.index == index)
                    .cloned()
                    .unwrap_or(ImageInfo {
                        index,
                        ..ImageInfo::default()
                    })
            })
            .collect::<Vec<_>>();

        let data_bytes = blobs
            .values()
            .fold(0u64, |a, b: &Blob| a.saturating_add(b.size));
        let entries = images
            .iter()
            .fold(0u64, |a, i| a.saturating_add(i.file_count + i.dir_count));
        let stats = StatFs {
            block_size: BLOCK as u32,
            blocks: data_bytes.div_ceil(BLOCK),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: if entries != 0 {
                entries
            } else {
                blobs.len() as u64
            },
            inodes_free: 0,
            name_max: 255,
        };
        let mut info = info_of(h, false);
        info.image_count = image_count as u32;
        info.solid = !solids.is_empty();
        Ok(Self {
            info,
            images,
            xml: xml_text,
            blob_table: h.blob_table,
            integrity: h.integrity,
            header_layout: (h.compression, h.chunk_size, h.pipable),
            parts,
            blobs,
            solids,
            metadata,
            select,
            cache,
            loaded: Vec::new(),
            max_metadata: max_metadata_size,
            stats,
        })
    }

    /// Header facts. `image_count` is the number of images that actually
    /// have metadata.
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// What the XML data says about each image, in index order.
    pub fn images(&self) -> &[ImageInfo] {
        &self.images
    }

    /// The XML data, decoded.
    pub fn xml(&self) -> &str {
        &self.xml
    }

    /// Filesystem statistics: the blocks are the uncompressed size of all
    /// distinct file contents, in 4 KiB units.
    pub fn stats(&self) -> StatFs {
        self.stats
    }

    fn extent(&self, hash: &[u8; 20]) -> Option<Extent> {
        let b = self.blobs.get(hash)?;
        match b.loc {
            Loc::Plain(res) => Some((res, 0, b.size)),
            Loc::Solid { res, offset } => Some((*self.solids.get(res as usize)?, offset, b.size)),
        }
    }

    fn missing(&self, hash: &[u8; 20]) -> Error {
        let hint = if self.info.total_parts > 1 {
            "; this is a split WIM, supply every part"
        } else {
            ""
        };
        invalid(format!(
            "data with SHA-1 {} is not in the blob table{hint}",
            hex(hash)
        ))
    }

    fn read_blob(
        &mut self,
        dev: &mut dyn BlockDevice,
        hash: &[u8; 20],
        limit: u64,
    ) -> Result<Vec<u8>> {
        if *hash == ZERO_HASH {
            return Ok(Vec::new());
        }
        let (res, offset, size) = self.extent(hash).ok_or_else(|| self.missing(hash))?;
        if size > limit {
            return Err(invalid(format!(
                "{size}-byte blob where at most {limit} fit"
            )));
        }
        let mut devs = Devices {
            primary: dev,
            extra: &mut self.parts,
        };
        // Grow with the data rather than trusting the declared size.
        let mut out = Vec::new();
        let mut done = 0u64;
        while done < size {
            let n = (size - done).min(HASH_BUF as u64) as usize;
            let at = out.len();
            out.resize(at + n, 0);
            self.cache
                .read(&mut devs, &res, offset + done, &mut out[at..])?;
            done += n as u64;
        }
        Ok(out)
    }

    /// SHA-1 of `size` bytes of `res` from `offset`.
    fn hash_extent(
        &mut self,
        dev: &mut dyn BlockDevice,
        (res, offset, size): Extent,
    ) -> Result<[u8; 20]> {
        let mut devs = Devices {
            primary: dev,
            extra: &mut self.parts,
        };
        let mut h = Sha1::new();
        let mut buf = vec![0u8; size.min(HASH_BUF as u64) as usize];
        let mut done = 0u64;
        while done < size {
            let n = (size - done).min(buf.len() as u64) as usize;
            let at = offset
                .checked_add(done)
                .ok_or_else(|| invalid("blob offset overflows"))?;
            self.cache.read(&mut devs, &res, at, &mut buf[..n])?;
            h.update(&buf[..n]);
            done += n as u64;
        }
        Ok(digest(h))
    }

    fn image(&mut self, dev: &mut dyn BlockDevice, idx: usize) -> Result<Arc<Image>> {
        if let Some(at) = self.loaded.iter().position(|(i, _)| *i == idx) {
            let e = self.loaded.remove(at);
            let img = e.1.clone();
            self.loaded.push(e);
            return Ok(img);
        }
        let m = self
            .metadata
            .get(idx)
            .ok_or_else(|| invalid("no such image"))?;
        let (res, hash) = (m.res, m.hash);
        let mut devs = Devices {
            primary: dev,
            extra: &mut self.parts,
        };
        let buf = self
            .cache
            .read_all(&mut devs, &res, self.max_metadata, "image metadata")?;
        if hash != ZERO_HASH && sha1(&buf) != hash {
            return Err(invalid(format!(
                "metadata of image {} fails its SHA-1 check",
                idx + 1
            )));
        }
        let img = Arc::new(meta::parse(&buf)?);
        if self.loaded.len() >= 2 {
            self.loaded.remove(0);
        }
        self.loaded.push((idx, img.clone()));
        Ok(img)
    }

    fn resolve(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<(Target, Option<Arc<Image>>)> {
        let mut parts = path.split('/').filter(|c| !c.is_empty() && *c != ".");
        let image = match self.select {
            Some(i) => i,
            None => {
                let Some(first) = parts.next() else {
                    return Ok((Target::Top, None));
                };
                first
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1 && n <= self.metadata.len() && n.to_string() == first)
                    .ok_or_else(|| not_found(path))?
                    - 1
            }
        };
        let img = self.image(dev, image)?;
        let mut node = 0u32;
        for name in parts {
            let dir = img
                .nodes
                .get(node as usize)
                .ok_or_else(|| not_found(path))?;
            let (first, _) = dir.children;
            let at = img
                .children(dir)
                .binary_search_by(|c| c.name.as_str().cmp(name))
                .map_err(|_| not_found(path))?;
            node = first + at as u32;
        }
        Ok((Target::Node { image, node }, Some(img)))
    }

    /// Resolve to a node of an image; `Err` for the directory of images.
    fn resolve_node(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<(usize, Arc<Image>, u32)> {
        match self.resolve(dev, path)? {
            (Target::Node { image, node }, Some(img)) => Ok((image, img, node)),
            _ => Err(Error::InvalidArgument(format!(
                "wim: {path:?} is the directory of images, not a file in one"
            ))),
        }
    }

    fn kind_of(node: &Node) -> EntryKind {
        let unix = node.extra.as_ref().and_then(|e| e.unix);
        match unix.map(|u| u.mode & 0o170000) {
            Some(0o020000) => EntryKind::Char,
            Some(0o060000) => EntryKind::Block,
            Some(0o010000) => EntryKind::Fifo,
            Some(0o140000) => EntryKind::Socket,
            _ if node.is_link() => EntryKind::Symlink,
            _ if node.attributes & meta::ATTR_DIRECTORY != 0 => EntryKind::Dir,
            _ => EntryKind::Regular,
        }
    }

    fn node_attrs(&self, image: usize, img: &Image, idx: u32) -> Result<FileAttrs> {
        let node = img
            .nodes
            .get(idx as usize)
            .ok_or_else(|| invalid("directory entry index out of range"))?;
        let kind = Self::kind_of(node);
        let unix = node.extra.as_ref().and_then(|e| e.unix);
        let mode = match (unix, kind) {
            (Some(u), _) => (u.mode & 0o7777) as u16,
            (None, EntryKind::Dir) => 0o755,
            (None, EntryKind::Symlink) => 0o777,
            (None, _) if node.attributes & meta::ATTR_READONLY != 0 => 0o444,
            (None, _) => 0o644,
        };
        let size = match kind {
            EntryKind::Regular => node
                .stream(StreamKind::Data, "")
                .and_then(|s| self.blobs.get(&s.hash))
                .map_or(0, |b| b.size),
            _ => 0,
        };
        let base = self.metadata.get(image).map_or(0, |m| m.inode_base);
        Ok(FileAttrs {
            kind,
            mode,
            uid: unix.map_or(0, |u| u.uid),
            gid: unix.map_or(0, |u| u.gid),
            size,
            blocks: size.div_ceil(512),
            nlink: node.nlink,
            atime: unix_time(node.last_access_time),
            mtime: unix_time(node.last_write_time),
            ctime: unix_time(node.last_write_time),
            rdev: match kind {
                EntryKind::Char | EntryKind::Block => unix.map_or(0, |u| u.rdev),
                _ => 0,
            },
            inode: if base == 0 {
                0
            } else {
                base.saturating_add(node.leader)
            },
        })
    }

    /// Attributes and Windows metadata of a path. Symbolic links are not
    /// followed.
    pub fn lookup(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Entry> {
        let (image, img, idx) = match self.resolve(dev, path)? {
            (Target::Node { image, node }, Some(img)) => (image, img, node),
            _ => {
                return Ok(Entry {
                    attrs: FileAttrs {
                        kind: EntryKind::Dir,
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        size: 0,
                        blocks: 0,
                        nlink: 2 + self.metadata.len() as u32,
                        atime: 0,
                        mtime: 0,
                        ctime: 0,
                        rdev: 0,
                        inode: 1,
                    },
                    image: 0,
                    attributes: meta::ATTR_DIRECTORY,
                    reparse_tag: 0,
                    creation_time: 0,
                    last_write_time: 0,
                    last_access_time: 0,
                    security_id: -1,
                    hard_link_group: 0,
                });
            }
        };
        let mut attrs = self.node_attrs(image, &img, idx)?;
        let node = &img.nodes[idx as usize];
        if attrs.kind == EntryKind::Symlink {
            // POSIX reports the length of the target.
            attrs.size = self
                .symlink_of(dev, node)
                .map_or(0, |target| target.len() as u64);
        }
        Ok(Entry {
            attrs,
            image: image as u32 + 1,
            attributes: node.attributes,
            reparse_tag: node.reparse_tag,
            creation_time: node.creation_time,
            last_write_time: node.last_write_time,
            last_access_time: node.last_access_time,
            security_id: node.security_id,
            hard_link_group: node.hard_link_group,
        })
    }

    /// List a directory, sorted by name. Symbolic links are not followed.
    pub fn list_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let (image, img, idx) = match self.resolve(dev, path)? {
            (Target::Node { image, node }, Some(img)) => (image, img, node),
            _ => {
                return Ok(self
                    .metadata
                    .iter()
                    .enumerate()
                    .map(|(i, m)| DirEntry {
                        name: (i + 1).to_string(),
                        inode: m.inode_base,
                        kind: EntryKind::Dir,
                        size: 0,
                    })
                    .collect());
            }
        };
        let dir = &img.nodes[idx as usize];
        if Self::kind_of(dir) != EntryKind::Dir {
            return Err(Error::InvalidArgument(format!(
                "wim: not a directory: {path:?}"
            )));
        }
        let (first, count) = dir.children;
        let mut out = Vec::with_capacity(count as usize);
        for (i, child) in img.children(dir).iter().enumerate() {
            let a = self.node_attrs(image, &img, first + i as u32)?;
            out.push(DirEntry {
                name: child.name.clone(),
                inode: a.inode,
                kind: a.kind,
                size: a.size,
            });
        }
        Ok(out)
    }

    /// The data streams of a file: its contents (empty name) if it has
    /// any, and its alternate data streams.
    pub fn streams(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<StreamInfo>> {
        let (_, img, idx) = self.resolve_node(dev, path)?;
        Ok(img.nodes[idx as usize]
            .streams
            .iter()
            .filter(|s| s.kind == StreamKind::Data)
            .map(|s| StreamInfo {
                name: s.name.clone(),
                size: self.blobs.get(&s.hash).map_or(0, |b| b.size),
                sha1: s.hash,
            })
            .collect())
    }

    /// Open the contents of a regular file.
    pub fn open_file_reader<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let (_, img, idx) = self.resolve_node(dev, path)?;
        if Self::kind_of(&img.nodes[idx as usize]) != EntryKind::Regular {
            return Err(Error::InvalidArgument(format!(
                "wim: not a regular file: {path:?}"
            )));
        }
        self.reader(dev, &img.nodes[idx as usize], "")
    }

    /// Open a data stream of a file or directory: `""` for the contents,
    /// otherwise the name of an alternate data stream.
    pub fn open_stream_reader<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
        stream: &str,
    ) -> Result<FileReader<'a>> {
        let (_, img, idx) = self.resolve_node(dev, path)?;
        let node = &img.nodes[idx as usize];
        if !stream.is_empty() && node.stream(StreamKind::Data, stream).is_none() {
            return Err(Error::InvalidArgument(format!(
                "wim: {path:?} has no stream {stream:?}"
            )));
        }
        self.reader(dev, node, stream)
    }

    fn reader<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        node: &Node,
        stream: &str,
    ) -> Result<FileReader<'a>> {
        let extent = match node.stream(StreamKind::Data, stream) {
            Some(s) if s.hash != ZERO_HASH => {
                Some(self.extent(&s.hash).ok_or_else(|| self.missing(&s.hash))?)
            }
            _ => None,
        };
        Ok(FileReader {
            wim: self,
            dev,
            extent,
            pos: 0,
        })
    }

    fn symlink_of(&mut self, dev: &mut dyn BlockDevice, node: &Node) -> Result<String> {
        let s = node
            .stream(StreamKind::Reparse, "")
            .ok_or_else(|| invalid("link without reparse data"))?;
        let data = self.read_blob(dev, &s.hash, REPARSE_LIMIT)?;
        link_target(node.reparse_tag, &data)
    }

    /// Target of a symbolic link or junction, as a POSIX path. It is not
    /// followed.
    pub fn read_symlink(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let (_, img, idx) = self.resolve_node(dev, path)?;
        let node = &img.nodes[idx as usize];
        if !node.is_link() {
            return Err(Error::InvalidArgument(format!(
                "wim: not a symbolic link: {path:?}"
            )));
        }
        self.symlink_of(dev, node)
    }

    /// Extended attributes: the Windows metadata under the names in
    /// [`xattr_keys`], then any Linux xattrs or Windows EAs stored with the
    /// file under their own names.
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let (Target::Node { node: idx, .. }, Some(img)) = self.resolve(dev, path)? else {
            return Ok(Vec::new());
        };
        let node = &img.nodes[idx as usize];
        let mut out = Vec::new();
        let mut push = |name: &str, value: Vec<u8>| {
            out.push(XattrPair {
                name: name.to_owned(),
                value,
            });
        };
        push(
            xattr_keys::DOS_ATTRS,
            node.attributes.to_le_bytes().to_vec(),
        );
        let times = [
            node.creation_time,
            node.last_write_time,
            node.last_write_time,
            node.last_access_time,
        ];
        push(
            xattr_keys::TIMES_RAW,
            times.iter().flat_map(|t| t.to_le_bytes()).collect(),
        );
        if let Some(sd) = img.descriptor(node.security_id) {
            push(xattr_keys::SECURITY, sd.to_vec());
        }
        if let Some(extra) = &node.extra {
            if let Some(short) = &extra.short_name {
                push(xattr_keys::SHORT_NAME, short.to_vec());
            }
            if let Some(id) = &extra.object_id {
                push(xattr_keys::OBJECT_ID, id.to_vec());
            }
        }
        // All streams of one file share the budget, which bounds the reply.
        let mut ads_budget = ADS_XATTR_LIMIT;
        for s in &node.streams {
            match s.kind {
                StreamKind::Reparse => {
                    let data = self.read_blob(dev, &s.hash, REPARSE_LIMIT)?;
                    let mut v = node.reparse_tag.to_le_bytes().to_vec();
                    v.extend_from_slice(&(data.len() as u16).to_le_bytes());
                    v.extend_from_slice(&node.rp_reserved.to_le_bytes());
                    v.extend_from_slice(&data);
                    push(xattr_keys::REPARSE, v);
                }
                StreamKind::Data if !s.name.is_empty() => {
                    let size = self.blobs.get(&s.hash).map_or(0, |b| b.size);
                    if size <= ads_budget {
                        ads_budget -= size;
                        let data = self.read_blob(dev, &s.hash, ADS_XATTR_LIMIT)?;
                        push(&format!("{}{}", xattr_keys::ADS_PREFIX, s.name), data);
                    }
                }
                StreamKind::Data => {}
            }
        }
        if let Some(extra) = &node.extra {
            for (name, value) in &extra.xattrs {
                push(&String::from_utf8_lossy(name), value.to_vec());
            }
        }
        Ok(out)
    }

    /// Whether the contents of a file hash to the SHA-1 it is stored under.
    /// An empty file verifies trivially.
    pub fn verify_file(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<bool> {
        let (_, img, idx) = self.resolve_node(dev, path)?;
        let Some(s) = img.nodes[idx as usize].stream(StreamKind::Data, "") else {
            return Ok(true);
        };
        if s.hash == ZERO_HASH {
            return Ok(true);
        }
        let extent = self.extent(&s.hash).ok_or_else(|| self.missing(&s.hash))?;
        Ok(self.hash_extent(dev, extent)? == s.hash)
    }

    /// Decode every blob and image metadata resource of every supplied
    /// part and compare it with its SHA-1.
    pub fn verify_blobs(&mut self, dev: &mut dyn BlockDevice) -> Result<BlobVerification> {
        let mut all: Vec<([u8; 20], Extent)> = self
            .blobs
            .keys()
            .filter_map(|h| Some((*h, self.extent(h)?)))
            .chain(
                self.metadata
                    .iter()
                    .map(|m| (m.hash, (m.res, 0, m.res.usize))),
            )
            .collect();
        // In file order, so that each chunk is decoded once.
        all.sort_by_key(|(_, (res, offset, _))| (res.dev, res.offset, *offset));
        let mut out = BlobVerification::default();
        for (hash, extent) in all {
            out.blobs += 1;
            out.bytes = out.bytes.saturating_add(extent.2);
            match self.hash_extent(dev, extent) {
                Ok(h) if h == hash => {}
                Ok(_) | Err(Error::InvalidImage(_)) | Err(Error::OutOfBounds { .. }) => {
                    out.corrupt.push(hash);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// Check the device passed in against its integrity table, which
    /// covers everything from the end of the header to the end of the blob
    /// table in fixed-size chunks.
    pub fn verify_integrity(&mut self, dev: &mut dyn BlockDevice) -> Result<Integrity> {
        if self.integrity.size == 0 {
            return Ok(Integrity::Absent);
        }
        let bad = || invalid("integrity table is malformed");
        let end = self
            .blob_table
            .offset
            .checked_add(self.blob_table.size)
            .filter(|&e| e >= resource::HEADER_SIZE && e <= dev.total_size())
            .ok_or_else(bad)?;
        let covered = end - resource::HEADER_SIZE;
        let (codec, chunk_size, pipable) = self.header_layout;
        let layout = if self.integrity.flags & resource::RES_FLAG_COMPRESSED != 0 {
            Layout::Chunked {
                codec,
                chunk_size,
                pipable,
            }
        } else {
            Layout::Raw
        };
        let res = Res {
            dev: 0,
            offset: self.integrity.offset,
            csize: self.integrity.size,
            usize: self.integrity.usize,
            layout,
        };
        let mut devs = Devices {
            primary: dev,
            extra: &mut self.parts,
        };
        let table = self
            .cache
            .read_all(&mut devs, &res, BLOB_TABLE_LIMIT, "integrity table")?;
        let size = u64::from(resource::le32(&table, 0)?);
        let entries = u64::from(resource::le32(&table, 4)?);
        let chunk = u64::from(resource::le32(&table, 8)?);
        if size != table.len() as u64
            || size != entries * 20 + 12
            || chunk == 0
            || entries != covered.div_ceil(chunk)
        {
            return Err(bad());
        }
        let mut buf = vec![0u8; chunk.min(HASH_BUF as u64) as usize];
        let mut at = resource::HEADER_SIZE;
        for (i, want) in table[12..].chunks_exact(20).enumerate() {
            let mut left = chunk.min(end - at);
            let mut h = Sha1::new();
            while left != 0 {
                let n = left.min(buf.len() as u64) as usize;
                resource::read_at(devs.primary, at, &mut buf[..n])?;
                h.update(&buf[..n]);
                at += n as u64;
                left -= n as u64;
            }
            if digest(h)[..] != *want {
                return Ok(Integrity::Corrupt { chunk: i as u32 });
            }
        }
        Ok(Integrity::Ok)
    }
}

/// Read the blob table of the part on device `d` into `blobs` and
/// `solids`, and its image metadata resources into `metadata` when given.
fn load_blob_table(
    devs: &mut Devices<'_>,
    cache: &mut ChunkCache,
    h: &Header,
    d: u16,
    mut metadata: Option<&mut Vec<(Res, [u8; 20])>>,
    blobs: &mut HashMap<[u8; 20], Blob>,
    solids: &mut Vec<Res>,
) -> Result<()> {
    if h.blob_table.size == 0 {
        return Ok(());
    }
    let res = Res::plain(h, d, &h.blob_table, cache.max_chunk)?;
    let raw = cache.read_all(devs, &res, BLOB_TABLE_LIMIT, "blob table")?;
    // Entry: resource header (24), part number (2), reference count (4),
    // SHA-1 (20).
    let entries: Vec<&[u8]> = raw.chunks_exact(BLOB_ENTRY).collect();
    let mine = |e: &[u8]| resource::le16(e, 24).is_ok_and(|p| p == h.part_number);
    let mut i = 0;
    while let Some(e) = entries.get(i) {
        let r = ResHdr::parse(e, 0)?;
        if r.flags & resource::RES_FLAG_SOLID == 0 {
            i += 1;
            if !mine(e) {
                continue;
            }
            let Ok(res) = Res::plain(h, d, &r, cache.max_chunk) else {
                continue;
            };
            let hash: [u8; 20] = resource::bytes(e, 30)?;
            if r.flags & resource::RES_FLAG_METADATA != 0 {
                if let Some(m) = metadata.as_deref_mut() {
                    m.push((res, hash));
                }
            } else {
                blobs.entry(hash).or_insert(Blob {
                    loc: Loc::Plain(res),
                    size: res.usize,
                });
            }
            continue;
        }
        // A run of solid entries: those whose uncompressed size is the
        // magic number introduce resources, the others are blobs addressed
        // by their offset in the concatenation of those resources.
        let run_end = entries[i..]
            .iter()
            .position(|e| {
                ResHdr::parse(e, 0).map_or(true, |r| r.flags & resource::RES_FLAG_SOLID == 0)
            })
            .map_or(entries.len(), |n| i + n);
        let run = &entries[i..run_end];
        i = run_end;
        let first_solid = solids.len();
        for e in run.iter().filter(|e| mine(e)) {
            let r = ResHdr::parse(e, 0)?;
            if r.usize == resource::SOLID_MAGIC {
                if solids.len() >= u32::MAX as usize {
                    return Err(invalid("too many solid resources"));
                }
                solids.push(Res::solid(devs.get(d)?, d, &r, cache.max_chunk)?);
            }
        }
        for e in run.iter().filter(|e| mine(e)) {
            let r = ResHdr::parse(e, 0)?;
            if r.usize == resource::SOLID_MAGIC || r.flags & resource::RES_FLAG_METADATA != 0 {
                continue;
            }
            let (mut offset, size) = (r.offset, r.size);
            for (idx, s) in solids.iter().enumerate().skip(first_solid) {
                if offset.checked_add(size).is_some_and(|end| end <= s.usize) {
                    blobs.entry(resource::bytes(e, 30)?).or_insert(Blob {
                        loc: Loc::Solid {
                            res: idx as u32,
                            offset,
                        },
                        size,
                    });
                    break;
                }
                match offset.checked_sub(s.usize) {
                    Some(o) => offset = o,
                    None => break,
                }
            }
        }
    }
    Ok(())
}

/// A seekable reader over one data stream. Reads decode one chunk at a
/// time; nothing of the file is buffered beyond the current chunk.
pub struct FileReader<'a> {
    wim: &'a mut Wim,
    dev: &'a mut dyn BlockDevice,
    extent: Option<Extent>,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.extent.map_or(0, |e| e.2)
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some((res, offset, size)) = self.extent else {
            return Ok(0);
        };
        let n = size.saturating_sub(self.pos).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        let at = offset
            .checked_add(self.pos)
            .ok_or_else(|| io::Error::other("wim: file offset overflows"))?;
        let mut devs = Devices {
            primary: &mut *self.dev,
            extra: &mut self.wim.parts,
        };
        self.wim
            .cache
            .read(&mut devs, &res, at, &mut buf[..n])
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.len()) + i128::from(x),
        };
        self.pos = u64::try_from(new)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "wim: invalid file offset"))?;
        Ok(self.pos)
    }
}
