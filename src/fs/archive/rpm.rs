//! Read RPM packages (binary and source).
//!
//! ```text
//! lead        96 bytes: ED AB EE DB, major, minor, type (0 binary, 1 source),
//!             arch, name[66], os, signature type (5 = header-style), pad
//! signature   a header structure, padded to a multiple of 8 bytes
//! header      a header structure: every package tag, file list included
//! payload     cpio archive, usually compressed
//! ```
//!
//! A header structure is `8E AD E8 01`, four reserved bytes, the entry
//! count and the data size (big-endian `u32`), then 16-byte index entries
//! `(tag, type, offset, count)` and the data store they point into. Since
//! RPM 4.0 the first entry is a *region* tag (61/62/63) whose 16-byte
//! trailer in the store gives the extent of the immutable region.
//!
//! The same layout serves the package generations this reader accepts:
//! RPM 3.x packages (no region, `OLDFILENAMES`, MD5 file digests, a
//! header+payload MD5 in the signature), v4 (regions,
//! `BASENAMES`/`DIRNAMES`/`DIRINDEXES`, SHA-1/SHA-256 header digests,
//! payload digests) and v6 (`RPMFORMAT` = 6, `LONGFILESIZES` only, SHA-256/
//! SHA-512/SHA3-256 digests).
//!
//! Directory listings, attributes and link targets come from the header
//! alone. The payload is walked once, on the first file read: that pass
//! records where each file's bytes sit in the decompressed cpio stream and
//! checks every digest the package carries (payload digests over the
//! compressed and uncompressed stream, the legacy header+payload MD5, and
//! each file's digest). The cpio archive is `newc` (`070701`), its CRC
//! variant (`070702`) or RPM's stripped form (`07070X`, used when a file
//! reaches 4 GiB), whose entries carry only the file's index in the header.
//!
//! RPM stores owners as names, not ids: [`FileAttrs`] reports uid/gid 0
//! unless the (ancient) numeric tags are present, and [`Rpm::owner`]
//! returns the names. `%ghost` files have no bytes in the package; they
//! are listed with size 0.

use super::rpm_deb_xar_stream as stream;
use super::rpm_xar_digest as digest;

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs};
use crate::{Error, Result};
use digest::{Hasher, unhex};
use std::collections::HashMap;
use stream::{Codec, Inflater, Meta, SliceReader, Tree};

const LEAD_MAGIC: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];
const LEAD_LEN: u64 = 96;
const HEADER_MAGIC: [u8; 4] = [0x8e, 0xad, 0xe8, 0x01];
/// Limits rpm itself enforces on a header.
const MAX_TAGS: u32 = 0xffff;
const MAX_STORE: u32 = 0x0fff_ffff;
const MAX_CPIO_NAME: u64 = 64 * 1024;
/// Most strings decoded from one tag (file names included), so that a
/// store full of empty strings cannot multiply into gigabytes of `String`s.
const MAX_STRINGS: usize = 1 << 22;

/// Header tags used by the reader; see [`Rpm::tag`] for the rest.
pub mod tag {
    pub const HEADERIMAGE: u32 = 61;
    pub const HEADERSIGNATURES: u32 = 62;
    pub const HEADERIMMUTABLE: u32 = 63;
    pub const HEADERI18NTABLE: u32 = 100;
    pub const NAME: u32 = 1000;
    pub const VERSION: u32 = 1001;
    pub const RELEASE: u32 = 1002;
    pub const EPOCH: u32 = 1003;
    pub const SUMMARY: u32 = 1004;
    pub const DESCRIPTION: u32 = 1005;
    pub const ARCH: u32 = 1022;
    pub const OLDFILENAMES: u32 = 1027;
    pub const FILESIZES: u32 = 1028;
    pub const FILEMODES: u32 = 1030;
    pub const FILEUIDS: u32 = 1031;
    pub const FILEGIDS: u32 = 1032;
    pub const FILERDEVS: u32 = 1033;
    pub const FILEMTIMES: u32 = 1034;
    pub const FILEDIGESTS: u32 = 1035;
    pub const FILELINKTOS: u32 = 1036;
    pub const FILEFLAGS: u32 = 1037;
    pub const FILEUSERNAME: u32 = 1039;
    pub const FILEGROUPNAME: u32 = 1040;
    pub const SOURCERPM: u32 = 1044;
    pub const FILEDEVICES: u32 = 1095;
    pub const FILEINODES: u32 = 1096;
    pub const SOURCEPACKAGE: u32 = 1106;
    pub const DIRINDEXES: u32 = 1116;
    pub const BASENAMES: u32 = 1117;
    pub const DIRNAMES: u32 = 1118;
    pub const PAYLOADFORMAT: u32 = 1124;
    pub const PAYLOADCOMPRESSOR: u32 = 1125;
    pub const LONGFILESIZES: u32 = 5008;
    pub const FILEDIGESTALGO: u32 = 5011;
    pub const PAYLOADSHA256: u32 = 5092;
    pub const PAYLOADSHA256ALGO: u32 = 5093;
    pub const PAYLOADSHA256ALT: u32 = 5097;
    pub const RPMFORMAT: u32 = 5114;
    pub const PAYLOADSHA512: u32 = 5121;
    pub const PAYLOADSHA512ALT: u32 = 5122;
    pub const PAYLOADSHA3_256: u32 = 5123;
    pub const PAYLOADSHA3_256ALT: u32 = 5124;

    /// Signature header: SHA-1, SHA-256 and SHA3-256 of the main header.
    pub const SIG_SHA1: u32 = 269;
    pub const SIG_LONGSIZE: u32 = 270;
    pub const SIG_SHA256: u32 = 273;
    pub const SIG_SHA3_256: u32 = 279;
    /// Signature header: size and MD5 of header plus payload.
    pub const SIG_SIZE: u32 = 1000;
    pub const SIG_MD5: u32 = 1004;
}

/// `RPMFILE_GHOST`: the file is owned but not shipped.
pub const FILE_FLAG_GHOST: u32 = 1 << 6;

fn invalid(what: impl std::fmt::Display) -> Error {
    Error::InvalidImage(format!("rpm: {what}"))
}

/// The value of one header tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Char(Vec<u8>),
    Int8(Vec<u8>),
    Int16(Vec<u16>),
    Int32(Vec<u32>),
    Int64(Vec<u64>),
    String(String),
    Bin(Vec<u8>),
    StringArray(Vec<String>),
    /// One string per locale of `HEADERI18NTABLE`.
    I18nString(Vec<String>),
}

impl Value {
    /// Integer payloads of any width, widened.
    fn ints(self) -> Option<Vec<u64>> {
        Some(match self {
            Value::Char(v) | Value::Int8(v) => v.into_iter().map(u64::from).collect(),
            Value::Int16(v) => v.into_iter().map(u64::from).collect(),
            Value::Int32(v) => v.into_iter().map(u64::from).collect(),
            Value::Int64(v) => v,
            _ => return None,
        })
    }

    fn strings(self) -> Option<Vec<String>> {
        match self {
            Value::String(s) => Some(vec![s]),
            Value::StringArray(v) | Value::I18nString(v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct IndexEntry {
    tag: u32,
    ty: u32,
    offset: u32,
    count: u32,
}

/// One header structure, kept as read: magic, counts, index and store.
struct Header {
    blob: Vec<u8>,
    entries: usize,
}

impl Header {
    /// Read the header structure at `at`; returns it with its end offset.
    fn read(dev: &mut dyn BlockDevice, at: u64, total: u64, what: &str) -> Result<(Header, u64)> {
        let mut intro = [0u8; 16];
        if total.saturating_sub(at) < 16 {
            return Err(invalid(format_args!("truncated {what} header")));
        }
        dev.read_at(at, &mut intro)?;
        if intro[..4] != HEADER_MAGIC {
            return Err(invalid(format_args!("bad {what} header magic")));
        }
        let il = u32::from_be_bytes([intro[8], intro[9], intro[10], intro[11]]);
        let dl = u32::from_be_bytes([intro[12], intro[13], intro[14], intro[15]]);
        if il > MAX_TAGS || dl > MAX_STORE {
            return Err(invalid(format_args!("oversized {what} header")));
        }
        let len = 16 + u64::from(il) * 16 + u64::from(dl);
        if len > total - at {
            return Err(invalid(format_args!("truncated {what} header")));
        }
        let mut blob = vec![0u8; len as usize];
        dev.read_at(at, &mut blob)?;
        let h = Header {
            blob,
            entries: il as usize,
        };
        h.check_region(what)?;
        Ok((h, at + len))
    }

    fn store(&self) -> &[u8] {
        self.blob.get(16 + self.entries * 16..).unwrap_or(&[])
    }

    fn entry(&self, i: usize) -> Option<IndexEntry> {
        let e = self.blob.get(16 + i * 16..16 + i * 16 + 16)?;
        let w = |k: usize| u32::from_be_bytes([e[k], e[k + 1], e[k + 2], e[k + 3]]);
        Some(IndexEntry {
            tag: w(0),
            ty: w(4),
            offset: w(8),
            count: w(12),
        })
    }

    fn find(&self, tag: u32) -> Option<IndexEntry> {
        (0..self.entries)
            .filter_map(|i| self.entry(i))
            .find(|e| e.tag == tag)
    }

    /// The region tag leading the index, if any.
    fn region(&self) -> Option<u32> {
        self.entry(0)
            .map(|e| e.tag)
            .filter(|t| (tag::HEADERIMAGE..=tag::HEADERIMMUTABLE).contains(t))
    }

    /// A region tag must be a 16-byte BIN whose trailer, in the store,
    /// repeats the tag and holds minus the byte size of the index entries
    /// the region spans.
    fn check_region(&self, what: &str) -> Result<()> {
        let Some(tag) = self.region() else {
            return Ok(());
        };
        let bad = || invalid(format_args!("malformed {what} header region"));
        let e = self.entry(0).ok_or_else(bad)?;
        let t = self
            .store()
            .get(e.offset as usize..)
            .and_then(|s| s.get(..16))
            .ok_or_else(bad)?;
        let w = |k: usize| u32::from_be_bytes([t[k], t[k + 1], t[k + 2], t[k + 3]]);
        let span = (w(8) as i32).unsigned_abs() as usize;
        if e.ty != 7
            || e.count != 16
            || w(0) != tag
            || w(4) != 7
            || w(12) != 16
            || (w(8) as i32) >= 0
            || !span.is_multiple_of(16)
            || span / 16 > self.entries
        {
            return Err(bad());
        }
        Ok(())
    }

    /// Decode a tag. Offsets and counts are checked against the store.
    fn get(&self, tag: u32) -> Result<Option<Value>> {
        let Some(e) = self.find(tag) else {
            return Ok(None);
        };
        let bad = || invalid(format_args!("tag {tag} points outside the header"));
        let data = self.store().get(e.offset as usize..).ok_or_else(bad)?;
        let n = e.count as usize;
        let fixed = |width: usize| -> Result<&[u8]> {
            n.checked_mul(width)
                .and_then(|len| data.get(..len))
                .ok_or_else(bad)
        };
        // `count` NUL-terminated strings; each needs at least its NUL, so
        // the count is bounded by the bytes that are left.
        let strings = |count: usize| -> Result<Vec<String>> {
            if count > data.len() || count > MAX_STRINGS {
                return Err(bad());
            }
            let mut out = Vec::with_capacity(count.min(4096));
            let mut rest = data;
            for _ in 0..count {
                let end = rest.iter().position(|&b| b == 0).ok_or_else(bad)?;
                out.push(String::from_utf8_lossy(&rest[..end]).into_owned());
                rest = &rest[end + 1..];
            }
            Ok(out)
        };
        Ok(Some(match e.ty {
            0 => Value::Null,
            1 => Value::Char(fixed(1)?.to_vec()),
            2 => Value::Int8(fixed(1)?.to_vec()),
            3 => Value::Int16(
                fixed(2)?
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect(),
            ),
            4 => Value::Int32(
                fixed(4)?
                    .chunks_exact(4)
                    .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            ),
            5 => Value::Int64(
                fixed(8)?
                    .chunks_exact(8)
                    .map(|c| u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
                    .collect(),
            ),
            6 => Value::String(strings(1)?.pop().unwrap_or_default()),
            7 => Value::Bin(fixed(1)?.to_vec()),
            8 => Value::StringArray(strings(n)?),
            9 => Value::I18nString(strings(n)?),
            other => return Err(invalid(format_args!("tag {tag} has unknown type {other}"))),
        }))
    }

    fn ints(&self, tag: u32) -> Result<Vec<u64>> {
        Ok(self.get(tag)?.and_then(Value::ints).unwrap_or_default())
    }

    fn strings(&self, tag: u32) -> Result<Vec<String>> {
        Ok(self.get(tag)?.and_then(Value::strings).unwrap_or_default())
    }

    fn string(&self, tag: u32) -> Result<Option<String>> {
        Ok(self.strings(tag)?.into_iter().next())
    }
}

/// Reader options.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Options {
    /// Check the header digests on open and the payload and file digests
    /// when the payload is first read (default). Without it a package with
    /// a damaged digest still opens and corrupt data is returned as stored.
    pub verify: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { verify: true }
    }
}

/// Per-node data: the file's index in the header arrays.
struct Data {
    file: u32,
}

impl Default for Data {
    fn default() -> Self {
        Data { file: u32::MAX }
    }
}

/// Where a header file's bytes are in the decompressed payload.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Missing,
    At {
        offset: u64,
        size: u64,
    },
    /// Present, but its digest does not match the header.
    Corrupt,
}

struct Payload {
    inf: Inflater,
    slots: Vec<Slot>,
}

enum PayloadState {
    Unread,
    Ready(Payload),
    Failed { unsupported: bool, message: String },
}

/// What the payload walk needs to know about each header file.
struct FileInfo {
    kind: EntryKind,
    size: u64,
    /// Members of this file's hard-link set (header indices, in order),
    /// when there are several.
    links: Option<u32>,
}

/// An opened RPM package.
pub struct Rpm {
    lead_version: (u8, u8),
    lead_source: bool,
    signature: Header,
    header: Header,
    /// Device extent of the payload.
    payload_at: u64,
    payload_len: u64,
    size: u64,
    verify: bool,
    tree: Tree<Data>,
    files: Vec<FileInfo>,
    link_sets: Vec<Vec<u32>>,
    flags: Vec<u32>,
    codec: std::result::Result<Codec, String>,
    /// Upper bound on the decompressed payload, from the header.
    limit: u64,
    payload: PayloadState,
}

/// Metadata of one path, as returned by [`Rpm::lookup`].
#[derive(Debug, Clone)]
pub struct Entry {
    pub attrs: FileAttrs,
}

/// Whether the device starts with an RPM lead followed by a header-style
/// signature.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < LEAD_LEN + 16 {
        return Ok(false);
    }
    let mut b = [0u8; 100];
    dev.read_at(0, &mut b)?;
    Ok(b[..4] == LEAD_MAGIC && b[96..100] == HEADER_MAGIC)
}

/// Open an RPM package; see [`Rpm::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Rpm> {
    Rpm::open(dev)
}

fn kind_of(mode: u64) -> EntryKind {
    match mode & 0o170000 {
        0o100000 => EntryKind::Regular,
        0o040000 => EntryKind::Dir,
        0o120000 => EntryKind::Symlink,
        0o020000 => EntryKind::Char,
        0o060000 => EntryKind::Block,
        0o010000 => EntryKind::Fifo,
        0o140000 => EntryKind::Socket,
        _ => EntryKind::Unknown,
    }
}

impl Rpm {
    /// Open a package, verifying its header digests.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open a package with explicit [`Options`].
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let total = dev.total_size();
        if total < LEAD_LEN + 16 {
            return Err(invalid("file too small"));
        }
        let mut lead = [0u8; LEAD_LEN as usize];
        dev.read_at(0, &mut lead)?;
        if lead[..4] != LEAD_MAGIC {
            return Err(invalid("bad lead magic"));
        }
        let lead_version = (lead[4], lead[5]);
        let sig_type = u16::from_be_bytes([lead[78], lead[79]]);
        if !(2..=4).contains(&lead_version.0) || sig_type != 5 {
            return Err(Error::Unsupported(format!(
                "rpm: package format {}.{} with signature type {sig_type} \
                 (only header-style signatures, RPM 2.1 and later, are readable)",
                lead_version.0, lead_version.1
            )));
        }
        let (signature, sig_end) = Header::read(dev, LEAD_LEN, total, "signature")?;
        let header_at = sig_end
            .checked_next_multiple_of(8)
            .ok_or_else(|| invalid("offset overflow"))?;
        let (header, payload_at) = Header::read(dev, header_at, total, "package")?;
        let header_len = payload_at - header_at;

        if options.verify {
            for (tag, h, name) in [
                (tag::SIG_SHA1, Hasher::by_pgp_id(2), "SHA-1"),
                (tag::SIG_SHA256, Hasher::by_pgp_id(8), "SHA-256"),
                (tag::SIG_SHA3_256, Some(Hasher::sha3_256()), "SHA3-256"),
            ] {
                let Some(Value::String(want)) = signature.get(tag)? else {
                    continue;
                };
                let Some(mut h) = h else { continue };
                h.update(&header.blob);
                if unhex(&want) != Some(h.finish()) {
                    return Err(invalid(format_args!("header {name} digest mismatch")));
                }
            }
        }

        // The signature may record the size of header plus payload; trust
        // it only to cut trailing bytes off, never to extend.
        let mut payload_len = total - payload_at;
        let declared = match signature.ints(tag::SIG_LONGSIZE)?.first() {
            Some(&v) => Some(v),
            None => signature.ints(tag::SIG_SIZE)?.first().copied(),
        };
        if let Some(d) = declared
            && d >= header_len
            && d - header_len < payload_len
        {
            payload_len = d - header_len;
        }

        let mut rpm = Rpm {
            lead_version,
            lead_source: u16::from_be_bytes([lead[6], lead[7]]) == 1,
            signature,
            header,
            payload_at,
            payload_len,
            size: total,
            verify: options.verify,
            tree: Tree::new("rpm"),
            files: Vec::new(),
            link_sets: Vec::new(),
            flags: Vec::new(),
            codec: Err(String::new()),
            limit: 0,
            payload: PayloadState::Unread,
        };
        rpm.codec = rpm.detect_codec(dev)?;
        rpm.build_tree()?;
        Ok(rpm)
    }

    /// The payload codec: by magic number first (rpm records no compressor
    /// for an uncompressed payload, and old packages none at all), then by
    /// `PAYLOADCOMPRESSOR`.
    fn detect_codec(
        &self,
        dev: &mut dyn BlockDevice,
    ) -> Result<std::result::Result<Codec, String>> {
        if let Some(f) = self.header.string(tag::PAYLOADFORMAT)?
            && f != "cpio"
        {
            return Ok(Err(format!("payload format {f:?}")));
        }
        let mut head = [0u8; 13];
        let n = self.payload_len.min(13) as usize;
        dev.read_at(self.payload_at, &mut head[..n])?;
        let head = &head[..n];
        if n == 0 || head.starts_with(b"0707") {
            return Ok(Ok(Codec::Stored));
        }
        if let Some(c @ (Codec::Gzip | Codec::Xz | Codec::Zstd | Codec::Bzip2)) = Codec::sniff(head)
        {
            return Ok(Ok(c));
        }
        let name = self.header.string(tag::PAYLOADCOMPRESSOR)?;
        Ok(match name.as_deref() {
            Some("gzip") | None => Ok(Codec::Gzip),
            Some("bzip2") => Ok(Codec::Bzip2),
            Some("xz") => Ok(Codec::Xz),
            Some("lzma") => Ok(Codec::Lzma),
            Some("zstd") => Ok(Codec::Zstd),
            Some(other) => Err(format!("payload compressor {other:?}")),
        })
    }

    /// Build the directory tree from the header's file tags.
    fn build_tree(&mut self) -> Result<()> {
        let h = &self.header;
        let base = h.strings(tag::BASENAMES)?;
        let names: Vec<String> = if base.is_empty() {
            h.strings(tag::OLDFILENAMES)?
        } else {
            let dirs = h.strings(tag::DIRNAMES)?;
            let index = h.ints(tag::DIRINDEXES)?;
            if index.len() != base.len() {
                return Err(invalid("DIRINDEXES and BASENAMES differ in length"));
            }
            base.iter()
                .zip(&index)
                .map(|(b, &d)| {
                    let dir = usize::try_from(d)
                        .ok()
                        .and_then(|d| dirs.get(d))
                        .ok_or_else(|| invalid("directory index out of range"))?;
                    Ok(format!("{dir}{b}"))
                })
                .collect::<Result<_>>()?
        };
        let sizes = {
            let long = h.ints(tag::LONGFILESIZES)?;
            if long.is_empty() {
                h.ints(tag::FILESIZES)?
            } else {
                long
            }
        };
        let modes = h.ints(tag::FILEMODES)?;
        let rdevs = h.ints(tag::FILERDEVS)?;
        let mtimes = h.ints(tag::FILEMTIMES)?;
        let links = h.strings(tag::FILELINKTOS)?;
        let flags = h.ints(tag::FILEFLAGS)?;
        let uids = h.ints(tag::FILEUIDS)?;
        let gids = h.ints(tag::FILEGIDS)?;
        let devices = h.ints(tag::FILEDEVICES)?;
        let inodes = h.ints(tag::FILEINODES)?;
        let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);

        let mut limit = 1u64 << 20;
        // Hard-link sets: regular files sharing (device, inode).
        let mut sets: HashMap<(u64, u64), u32> = HashMap::new();
        let mut first_node: Vec<usize> = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let mode = at(&modes, i);
            let kind = kind_of(mode);
            let ghost = at(&flags, i) & u64::from(FILE_FLAG_GHOST) != 0;
            let size = at(&sizes, i);
            self.flags.push(at(&flags, i) as u32);
            limit = limit
                .saturating_add(size.saturating_mul(2))
                .saturating_add(2 * name.len() as u64 + 256);
            let mut info = FileInfo {
                kind,
                size,
                links: None,
            };
            let node = self.tree.insert(name)?;
            let mut meta = Meta::new(kind, (mode & 0o7777) as u16);
            meta.uid = at(&uids, i) as u32;
            meta.gid = at(&gids, i) as u32;
            meta.mtime = stream::time32(at(&mtimes, i));
            meta.atime = meta.mtime;
            meta.ctime = meta.mtime;
            match kind {
                EntryKind::Regular if !ghost => meta.size = size,
                EntryKind::Symlink => meta.link = Some(links.get(i).cloned().unwrap_or_default()),
                EntryKind::Char | EntryKind::Block => {
                    // FILERDEVS is the historic 16-bit dev_t.
                    let r = at(&rdevs, i);
                    meta.rdev =
                        crate::fs::devnum::encode_devnum((r >> 8) as u32 & 0xff, r as u32 & 0xff);
                }
                _ => {}
            }
            if kind == EntryKind::Regular
                && let (Some(&dev), Some(&ino)) = (devices.get(i), inodes.get(i))
            {
                let next = self.link_sets.len() as u32;
                let set = *sets.entry((dev, ino)).or_insert(next);
                if set == next {
                    self.link_sets.push(Vec::new());
                    first_node.push(node.unwrap_or(usize::MAX));
                }
                info.links = Some(set);
                if let Some(members) = self.link_sets.get_mut(set as usize) {
                    members.push(i as u32);
                    if members.len() > 1
                        && let Some(&p) = first_node.get(set as usize)
                        && p != usize::MAX
                        && Some(p) != node
                    {
                        meta.primary = Some(p);
                    }
                }
            }
            self.files.push(info);
            let Some(node) = node else { continue };
            let linked = meta.primary;
            if self.tree.set(node, meta, Data { file: i as u32 })
                && let Some(p) = linked
            {
                let m = self.tree.meta_mut(p);
                m.nlink = m.nlink.saturating_add(1);
            }
        }
        self.limit = limit;
        Ok(())
    }

    // ---- package facts --------------------------------------------------

    /// `(major, minor)` of the lead; 3.0 for nearly every package, 4.0 for
    /// v6 ones.
    pub fn lead_version(&self) -> (u8, u8) {
        self.lead_version
    }

    /// The package format generation: 6 when `RPMFORMAT` says so, 4 when the
    /// header has an immutable region, else 3.
    pub fn format_version(&self) -> u32 {
        match self.header.ints(tag::RPMFORMAT) {
            Ok(v) if v.first().is_some_and(|&v| v >= 6) => v[0] as u32,
            _ if self.header.region().is_some() => 4,
            _ => 3,
        }
    }

    /// Whether this is a source package.
    pub fn is_source(&self) -> bool {
        if self.header.region().is_none() {
            // Before RPM 4 only the lead told the two apart.
            return self.lead_source;
        }
        self.header.find(tag::SOURCEPACKAGE).is_some() || self.header.find(tag::SOURCERPM).is_none()
    }

    pub fn name(&self) -> Option<String> {
        self.header.string(tag::NAME).ok().flatten()
    }

    pub fn version(&self) -> Option<String> {
        self.header.string(tag::VERSION).ok().flatten()
    }

    pub fn release(&self) -> Option<String> {
        self.header.string(tag::RELEASE).ok().flatten()
    }

    pub fn arch(&self) -> Option<String> {
        self.header.string(tag::ARCH).ok().flatten()
    }

    pub fn epoch(&self) -> Option<u32> {
        let v = self.header.ints(tag::EPOCH).ok()?;
        v.first().map(|&e| e as u32)
    }

    /// The payload compression: `none`, `gzip`, `bzip2`, `xz`, `lzma` or
    /// `zstd`; `None` when the package names one this reader does not know.
    pub fn payload_compression(&self) -> Option<&'static str> {
        Some(match self.codec.as_ref().ok()? {
            Codec::Stored => "none",
            Codec::Gzip | Codec::Zlib => "gzip",
            Codec::Bzip2 => "bzip2",
            Codec::Xz => "xz",
            Codec::Lzma => "lzma",
            Codec::Zstd => "zstd",
        })
    }

    /// A tag of the main header (see [`tag`] for the numbers).
    pub fn tag(&self, tag: u32) -> Result<Option<Value>> {
        self.header.get(tag)
    }

    /// A tag of the signature header.
    pub fn signature_tag(&self, tag: u32) -> Result<Option<Value>> {
        self.signature.get(tag)
    }

    /// Tag numbers of the main header, in stored order.
    pub fn tags(&self) -> Vec<u32> {
        (0..self.header.entries)
            .filter_map(|i| self.header.entry(i))
            .map(|e| e.tag)
            .collect()
    }

    fn file_index(&self, path: &str) -> Result<usize> {
        let i = self.tree.lookup(path)?;
        let f = self.tree.data(i).file as usize;
        if f >= self.files.len() {
            return Err(Error::InvalidArgument(format!(
                "rpm: {path:?} is not a packaged file"
            )));
        }
        Ok(f)
    }

    /// Owner and group names of a packaged file.
    pub fn owner(&self, path: &str) -> Result<(String, String)> {
        let f = self.file_index(path)?;
        let pick = |tag| -> Result<String> {
            Ok(self
                .header
                .strings(tag)?
                .into_iter()
                .nth(f)
                .unwrap_or_default())
        };
        Ok((pick(tag::FILEUSERNAME)?, pick(tag::FILEGROUPNAME)?))
    }

    /// `FILEFLAGS` of a packaged file (`FILE_FLAG_GHOST`, config, doc, ...).
    pub fn file_flags(&self, path: &str) -> Result<u32> {
        let f = self.file_index(path)?;
        Ok(self.flags.get(f).copied().unwrap_or(0))
    }

    // ---- payload --------------------------------------------------------

    /// Walk the payload now and check every digest, instead of on the
    /// first file read.
    pub fn verify_payload(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        self.payload(dev).map(|_| ())
    }

    fn payload(&mut self, dev: &mut dyn BlockDevice) -> Result<&mut Payload> {
        if matches!(self.payload, PayloadState::Unread) {
            self.payload = match self.index_payload(dev) {
                Ok(p) => PayloadState::Ready(p),
                // A device error may be transient; do not latch it.
                Err(Error::Io(e)) => return Err(Error::Io(e)),
                Err(e) => PayloadState::Failed {
                    unsupported: matches!(e, Error::Unsupported(_)),
                    message: e.to_string(),
                },
            };
        }
        match &mut self.payload {
            PayloadState::Ready(p) => Ok(p),
            PayloadState::Failed {
                unsupported: true,
                message,
            } => Err(Error::Unsupported(message.clone())),
            PayloadState::Failed { message, .. } => Err(Error::InvalidImage(message.clone())),
            PayloadState::Unread => Err(invalid("payload not indexed")),
        }
    }

    /// Digests to check during the walk: `(hasher, expected, label)`.
    fn expected_digests(
        &self,
        over_compressed: bool,
    ) -> Result<Vec<(Hasher, Vec<u8>, &'static str)>> {
        let mut out = Vec::new();
        let h = &self.header;
        let candidates: [(u32, Option<Hasher>, &'static str); 3] = if over_compressed {
            let algo = h
                .ints(tag::PAYLOADSHA256ALGO)?
                .first()
                .copied()
                .unwrap_or(8);
            [
                (
                    tag::PAYLOADSHA256,
                    Hasher::by_pgp_id(algo as u32),
                    "payload digest",
                ),
                (tag::PAYLOADSHA512, Hasher::by_pgp_id(10), "payload SHA-512"),
                (
                    tag::PAYLOADSHA3_256,
                    Some(Hasher::sha3_256()),
                    "payload SHA3-256",
                ),
            ]
        } else {
            let algo = h
                .ints(tag::PAYLOADSHA256ALGO)?
                .first()
                .copied()
                .unwrap_or(8);
            [
                (
                    tag::PAYLOADSHA256ALT,
                    Hasher::by_pgp_id(algo as u32),
                    "uncompressed payload digest",
                ),
                (
                    tag::PAYLOADSHA512ALT,
                    Hasher::by_pgp_id(10),
                    "uncompressed payload SHA-512",
                ),
                (
                    tag::PAYLOADSHA3_256ALT,
                    Some(Hasher::sha3_256()),
                    "uncompressed payload SHA3-256",
                ),
            ]
        };
        for (tag, hasher, label) in candidates {
            let (Some(want), Some(hasher)) = (h.string(tag)?, hasher) else {
                continue;
            };
            if let Some(want) = unhex(&want).filter(|w| !w.is_empty()) {
                out.push((hasher, want, label));
            }
        }
        if over_compressed
            && let Some(Value::Bin(want)) = self.signature.get(tag::SIG_MD5)?
            && let Some(mut md5) = Hasher::by_pgp_id(1)
        {
            md5.update(&self.header.blob);
            out.push((md5, want, "header+payload MD5"));
        }
        Ok(out)
    }

    fn index_payload(&mut self, dev: &mut dyn BlockDevice) -> Result<Payload> {
        let codec = match &self.codec {
            Ok(c) => *c,
            Err(what) => return Err(Error::Unsupported(format!("rpm: {what}"))),
        };
        let mut inf = Inflater::new("rpm", codec, self.payload_at, self.payload_len, self.limit)?;
        let verify = self.verify;
        let (mut packed, mut plain) = if verify {
            (self.expected_digests(true)?, self.expected_digests(false)?)
        } else {
            (Vec::new(), Vec::new())
        };
        let digests = if verify {
            self.header.strings(tag::FILEDIGESTS)?
        } else {
            Vec::new()
        };
        let digest_algo = self
            .header
            .ints(tag::FILEDIGESTALGO)?
            .first()
            .copied()
            .unwrap_or(1) as u32;
        let mut slots = vec![Slot::Missing; self.files.len()];

        let mut feed = Feed {
            inf: &mut inf,
            dev,
            pos: 0,
            packed: &mut packed,
            plain: &mut plain,
            scratch: vec![0u8; 64 * 1024],
        };
        loop {
            feed.align(verify)?;
            let mut magic = [0u8; 6];
            if !feed.exact(&mut magic)? {
                // rpm insists on the trailer; a payload that just ends is
                // accepted here, its digests still decide.
                break;
            }
            let (file, size, check) = match &magic {
                b"07070X" => {
                    let mut fx = [0u8; 8];
                    feed.must(&mut fx)?;
                    let fx = hex(&fx)? as usize;
                    let info = self
                        .files
                        .get(fx)
                        .ok_or_else(|| invalid("payload names a file the header lacks"))?;
                    let size = match info.kind {
                        EntryKind::Regular if self.has_content(fx) => info.size,
                        EntryKind::Symlink => info.size,
                        _ => 0,
                    };
                    feed.align(verify)?;
                    (Some(fx), size, None)
                }
                b"070701" | b"070702" => {
                    let mut h = [0u8; 104];
                    feed.must(&mut h)?;
                    let field = |i: usize| hex(&h[i * 8..i * 8 + 8]);
                    let size = field(6)?;
                    let name_len = field(11)?;
                    if name_len == 0 || name_len > MAX_CPIO_NAME {
                        return Err(invalid("bad cpio name length"));
                    }
                    let mut name = vec![0u8; name_len as usize];
                    feed.must(&mut name)?;
                    feed.align(verify)?;
                    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                    let name = String::from_utf8_lossy(&name[..end]);
                    if name == "TRAILER!!!" {
                        break;
                    }
                    let file = self
                        .tree
                        .find(&name)
                        .map(|n| self.tree.data(n).file as usize)
                        .filter(|&f| f < self.files.len());
                    let check = (&magic == b"070702").then_some(field(12)? as u32);
                    (file, size, check)
                }
                _ => return Err(invalid("bad cpio magic in payload")),
            };
            let regular = file.filter(|&f| self.files[f].kind == EntryKind::Regular);
            if let Some(f) = regular
                && (size > 0 || slots[f] == Slot::Missing)
            {
                slots[f] = Slot::At {
                    offset: feed.pos,
                    size,
                };
            }
            // Hash the body when there is something to compare it with.
            let mut hasher = regular
                .filter(|_| verify && size > 0)
                .and_then(|f| digests.get(f))
                .and_then(|d| unhex(d).filter(|d| !d.is_empty()))
                .and_then(|want| Some((Hasher::by_pgp_id(digest_algo)?, want)));
            let mut sum = 0u32;
            let need_bytes = verify || check.is_some();
            let passed = feed.body(size, need_bytes, &mut |b| {
                if let Some((h, _)) = hasher.as_mut() {
                    h.update(b);
                }
                if check.is_some() {
                    sum = b.iter().fold(sum, |s, &x| s.wrapping_add(u32::from(x)));
                }
            })?;
            if passed != size {
                return Err(invalid("payload ends inside a file"));
            }
            let mut good = check.is_none_or(|c| c == sum);
            if let Some((h, want)) = hasher {
                good &= h.finish() == want;
            }
            if !good && let Some(f) = regular {
                slots[f] = Slot::Corrupt;
            }
        }
        if verify {
            feed.finish()?;
            for (h, want, label) in packed.into_iter().chain(plain) {
                if h.finish() != want {
                    return Err(invalid(format_args!("{label} mismatch")));
                }
            }
        }
        // Every member of a hard-link set reads the one stored copy.
        for set in &self.link_sets {
            let stored = set
                .iter()
                .map(|&f| slots[f as usize])
                .filter(|s| *s != Slot::Missing)
                .max_by_key(|s| match s {
                    Slot::At { size, .. } => *size,
                    _ => u64::MAX,
                });
            if let Some(s) = stored {
                for &f in set {
                    slots[f as usize] = s;
                }
            }
        }
        Ok(Payload { inf, slots })
    }

    /// Whether header file `f` carries bytes in a stripped-cpio payload:
    /// of a hard-link set only the last member does.
    fn has_content(&self, f: usize) -> bool {
        match self.files.get(f).and_then(|i| i.links) {
            Some(set) => self
                .link_sets
                .get(set as usize)
                .and_then(|m| m.last())
                .is_none_or(|&last| last as usize == f),
            None => true,
        }
    }

    // ---- filesystem view ------------------------------------------------

    fn stats(&self) -> crate::fs::StatFs {
        self.tree.stats(self.size)
    }

    /// Stat a path. Hard links report the file they share; symbolic links
    /// are not followed.
    pub fn lookup(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Entry> {
        Ok(Entry {
            attrs: self.tree.attrs(self.tree.lookup(path)?),
        })
    }

    /// List a directory.
    pub fn list_path(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        self.tree.list(path)
    }

    /// Open a seekable reader on a regular file. The first call walks the
    /// whole payload (see the module documentation).
    pub fn open_file_reader<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let i = self.tree.regular(path)?;
        let len = self.tree.meta(i).size;
        let f = self.tree.data(i).file as usize;
        if len == 0 {
            // Empty and %ghost files need no payload.
            return Ok(FileReader(None));
        }
        let payload = self.payload(dev)?;
        match payload.slots.get(f) {
            Some(&Slot::At { offset, size }) if size == len => Ok(FileReader(Some(SliceReader {
                inf: &mut payload.inf,
                dev,
                start: offset,
                len,
                pos: 0,
            }))),
            Some(Slot::At { .. }) => Err(invalid(format_args!(
                "{path:?}: size in the payload differs from the header"
            ))),
            Some(Slot::Corrupt) => Err(invalid(format_args!("{path:?}: file digest mismatch"))),
            _ => Err(invalid(format_args!("{path:?} has no data in the payload"))),
        }
    }

    /// The target of a symbolic link.
    pub fn read_symlink(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        self.tree.symlink(path)
    }
}

/// Parse a fixed-width hexadecimal cpio field.
fn hex(field: &[u8]) -> Result<u64> {
    std::str::from_utf8(field)
        .ok()
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .ok_or_else(|| invalid("bad hexadecimal field in cpio header"))
}

type Expected = Vec<(Hasher, Vec<u8>, &'static str)>;

/// Sequential reader over the decompressed payload that keeps the payload
/// digests up to date: `packed` over the compressed bytes, `plain` over
/// the decompressed ones.
struct Feed<'a> {
    inf: &'a mut Inflater,
    dev: &'a mut dyn BlockDevice,
    pos: u64,
    packed: &'a mut Expected,
    plain: &'a mut Expected,
    scratch: Vec<u8>,
}

impl Feed<'_> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        let packed = &mut *self.packed;
        let n = self.inf.read_at(self.dev, self.pos, out, &mut |b| {
            for (h, _, _) in packed.iter_mut() {
                h.update(b);
            }
        })?;
        for (h, _, _) in self.plain.iter_mut() {
            h.update(&out[..n]);
        }
        self.pos += n as u64;
        Ok(n)
    }

    /// Fill `out`; `Ok(false)` when the stream ends before its first byte.
    fn exact(&mut self, out: &mut [u8]) -> Result<bool> {
        let mut got = 0;
        while got < out.len() {
            let n = self.read(&mut out[got..])?;
            if n == 0 {
                if got == 0 {
                    return Ok(false);
                }
                return Err(invalid("payload ends inside a cpio header"));
            }
            got += n;
        }
        Ok(true)
    }

    fn must(&mut self, out: &mut [u8]) -> Result<()> {
        if self.exact(out)? {
            Ok(())
        } else {
            Err(invalid("payload ends inside a cpio header"))
        }
    }

    /// Pass over up to `size` body bytes, showing them to `see` when
    /// `read` is set and merely skipping them otherwise. Returns how many
    /// there were before the stream ended.
    fn body(&mut self, size: u64, read: bool, see: &mut dyn FnMut(&[u8])) -> Result<u64> {
        if !read {
            self.pos = self
                .pos
                .checked_add(size)
                .ok_or_else(|| invalid("cpio member size overflow"))?;
            return Ok(size);
        }
        let mut left = size;
        let mut buf = std::mem::take(&mut self.scratch);
        let mut result = Ok(());
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            match self.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => {
                    see(&buf[..n]);
                    left -= n as u64;
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        self.scratch = buf;
        result.map(|()| size - left)
    }

    /// Skip to the next 4-byte boundary.
    fn align(&mut self, read: bool) -> Result<()> {
        let pad = (4 - self.pos % 4) % 4;
        if !read {
            self.pos += pad;
            return Ok(());
        }
        let mut b = [0u8; 3];
        // Padding may be cut short by the end of the stream.
        self.exact(&mut b[..pad as usize]).map(|_| ())
    }

    /// Run both streams to their ends so the digests cover all of them.
    fn finish(&mut self) -> Result<()> {
        self.body(u64::MAX, true, &mut |_| {})?;
        let packed = &mut *self.packed;
        self.inf.drain(self.dev, &mut |b| {
            for (h, _, _) in packed.iter_mut() {
                h.update(b);
            }
        })
    }
}

/// A seekable file inside the package payload (`None`: an empty file).
pub struct FileReader<'a>(Option<SliceReader<'a>>);

impl std::io::Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.0 {
            Some(r) => r.read(buf),
            None => Ok(0),
        }
    }
}

impl std::io::Seek for FileReader<'_> {
    fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
        match &mut self.0 {
            Some(r) => r.seek(from),
            None => stream::seek_to(0, 0, from),
        }
    }
}

impl crate::fs::FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.0.as_ref().map_or(0, |r| r.len)
    }
}

readonly_filesystem!(Rpm, "rpm");
