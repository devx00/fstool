//! Read xar archives (`.xar`, macOS `.pkg` flat packages, Safari
//! extensions).
//!
//! ```text
//! header   "xar!", header size (u16), version (u16), compressed and
//!          uncompressed TOC length (u64 each), TOC checksum algorithm
//!          (u32); all big-endian. A longer header carries the name of an
//!          algorithm that has no number ("other").
//! TOC      zlib-compressed XML
//! heap     everything after the TOC; the XML addresses it by offset
//! ```
//!
//! The TOC's `<file>` elements nest to form the tree. A file's `<data>`
//! names its heap extent (`offset`, `length`), the size once decoded
//! (`size`), the encoding (`application/octet-stream`, `x-gzip` — a zlib
//! stream —, `x-bzip2`, `x-lzma`, `x-xz`) and checksums of the stored and
//! decoded bytes. Extended attributes are `<ea>` elements with the same
//! fields. Hard links are `<type link="original">` on the file that holds
//! the data and `<type link="ID">` on the others.
//!
//! The TOC checksum is verified on open. Every heap member is its own
//! compressed stream, so a file reader decodes only its member; its
//! checksums are verified when it is read from start to end. Signatures
//! are parsed (see [`Xar::signatures`]) but not verified.

use super::rpm_deb_xar_stream as stream;
use super::rpm_xar_digest as digest;

use crate::block::BlockDevice;
use crate::compression::{Algo, decompress};
use crate::fs::{DirEntry, EntryKind, FileAttrs, XattrPair};
use crate::xml::{self, Element};
use crate::{Error, Result};
use digest::{Hasher, unhex};
use std::collections::HashMap;
use std::io;
use stream::{Codec, Inflater, Meta, Tree, time32};

const MAGIC: &[u8; 4] = b"xar!";
const MIN_HEADER: u64 = 28;
/// Largest TOC accepted, decoded.
const MAX_TOC: u64 = 64 * 1024 * 1024;
/// Deepest `<file>` nesting accepted (plus the elements around it).
const MAX_DEPTH: usize = 1024;
/// Largest extended attribute value returned.
const MAX_EA: u64 = 64 * 1024 * 1024;

fn invalid(what: impl std::fmt::Display) -> Error {
    Error::InvalidImage(format!("xar: {what}"))
}

/// Reader options.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Options {
    /// Check the TOC checksum on open and member checksums on read
    /// (default).
    pub verify: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { verify: true }
    }
}

/// A `<signature>` or `<x-signature>` of the TOC. Not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Element name: `signature` or `x-signature`.
    pub element: String,
    /// `style` attribute: `RSA`, `CMS`, ...
    pub style: String,
    /// Heap offset and size of the signature blob.
    pub offset: u64,
    pub size: u64,
    /// Number of `<X509Certificate>` elements attached.
    pub certificates: usize,
}

/// A checksum as the TOC states it: algorithm name and digest.
type Sum = (String, Vec<u8>);

/// One heap member.
#[derive(Clone, Default)]
struct Member {
    /// Offset from the start of the heap, and stored length (`<length>`).
    offset: u64,
    stored: u64,
    /// Size once decoded (`<size>`).
    plain: u64,
    encoding: String,
    archived: Option<Sum>,
    extracted: Option<Sum>,
}

#[derive(Default)]
struct Data {
    member: Option<Member>,
    eas: Vec<(String, Member)>,
}

/// An opened xar archive.
pub struct Xar {
    version: u16,
    toc_style: String,
    heap: u64,
    size: u64,
    verify: bool,
    tree: Tree<Data>,
    signatures: Vec<Signature>,
}

/// Metadata of one path, as returned by [`Xar::lookup`].
#[derive(Debug, Clone)]
pub struct Entry {
    pub attrs: FileAttrs,
}

/// Whether the device starts with a xar header.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let total = dev.total_size();
    if total < MIN_HEADER {
        return Ok(false);
    }
    let mut h = [0u8; 8];
    dev.read_at(0, &mut h)?;
    let size = u64::from(u16::from_be_bytes([h[4], h[5]]));
    Ok(&h[..4] == MAGIC && size >= MIN_HEADER && size <= total)
}

/// Open a xar archive; see [`Xar::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Xar> {
    Xar::open(dev)
}

fn text_of(e: &Element, name: &str) -> Option<String> {
    e.child(name).map(|c| c.text().trim().to_owned())
}

fn num_of(e: &Element, name: &str) -> Option<u64> {
    text_of(e, name)?.parse().ok()
}

/// `<archived-checksum style="sha1">hex</archived-checksum>`.
fn sum_of(e: &Element, name: &str) -> Option<Sum> {
    let c = e.child(name)?;
    Some((c.attr("style")?.to_owned(), unhex(&c.text())?))
}

fn member_of(e: &Element) -> Member {
    Member {
        offset: num_of(e, "offset").unwrap_or(0),
        stored: num_of(e, "length").unwrap_or(0),
        plain: num_of(e, "size").unwrap_or(0),
        encoding: e
            .child("encoding")
            .and_then(|c| c.attr("style"))
            .unwrap_or("application/octet-stream")
            .to_owned(),
        archived: sum_of(e, "archived-checksum"),
        extracted: sum_of(e, "extracted-checksum"),
    }
}

/// Seconds since the epoch of `YYYY-MM-DDThh:mm:ss[.fff][Z]` (UTC), clamped
/// to the 32-bit range; 0 when unparseable.
fn timestamp(s: &str) -> u32 {
    let mut f = [0i64; 6];
    let mut parts = s
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty());
    for slot in &mut f {
        match parts.next().and_then(|p| p.parse::<i64>().ok()) {
            Some(v) => *slot = v,
            None => return 0,
        }
    }
    let [y, m, d, hh, mm, ss] = f;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || y > 9999 || hh > 23 || mm > 59 || ss > 60
    {
        return 0;
    }
    // Days from the civil date (proleptic Gregorian), 1970-01-01 = 0.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    time32(u64::try_from(secs).unwrap_or(0))
}

/// Standard base64 (padding optional, whitespace ignored).
fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

impl Xar {
    /// Open an archive, verifying the TOC checksum.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open an archive with explicit [`Options`].
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let total = dev.total_size();
        if total < MIN_HEADER {
            return Err(invalid("file too small"));
        }
        let mut h = [0u8; MIN_HEADER as usize];
        dev.read_at(0, &mut h)?;
        if &h[..4] != MAGIC {
            return Err(invalid("bad magic"));
        }
        let header_size = u64::from(u16::from_be_bytes([h[4], h[5]]));
        let version = u16::from_be_bytes([h[6], h[7]]);
        let toc_stored = u64::from_be_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
        let toc_length =
            u64::from_be_bytes([h[16], h[17], h[18], h[19], h[20], h[21], h[22], h[23]]);
        let algorithm = u32::from_be_bytes([h[24], h[25], h[26], h[27]]);
        if header_size < MIN_HEADER || header_size > total {
            return Err(invalid("bad header size"));
        }
        if version > 1 {
            return Err(Error::Unsupported(format!("xar: format version {version}")));
        }
        // zlib expands by at most a factor of about 1032.
        if toc_stored > total - header_size
            || toc_length > MAX_TOC
            || toc_length / 1040 > toc_stored
        {
            return Err(invalid("bad table of contents length"));
        }
        // A header longer than 28 bytes names the checksum algorithm.
        let mut named = vec![0u8; (header_size - MIN_HEADER) as usize];
        dev.read_at(MIN_HEADER, &mut named)?;
        let end = named.iter().position(|&b| b == 0).unwrap_or(named.len());
        let named = String::from_utf8_lossy(&named[..end]).into_owned();
        let header_style = match (algorithm, named.is_empty()) {
            (0, _) => "none".to_owned(),
            (1, _) => "sha1".to_owned(),
            (2, _) => "md5".to_owned(),
            // 3 is "other, named in the header" in xar 1.6 and SHA-256 in
            // Apple's xar, whose header stays at 28 bytes; 4 is SHA-512.
            (_, false) => named,
            (3, true) => "sha256".to_owned(),
            (4, true) => "sha512".to_owned(),
            (n, true) => format!("#{n}"),
        };

        let mut packed = vec![0u8; toc_stored as usize];
        dev.read_at(header_size, &mut packed)?;
        let toc = decompress(Algo::Zlib, &packed, toc_length as usize)?;
        let limits = xml::Limits {
            max_input: toc.len().max(1),
            max_depth: MAX_DEPTH,
            ..Default::default()
        };
        let root = xml::parse(&toc, limits)?;
        drop(toc);
        if root.name != "xar" {
            return Err(invalid("table of contents has no <xar> root"));
        }
        let toc = root
            .child("toc")
            .ok_or_else(|| invalid("table of contents has no <toc>"))?;
        let heap = header_size + toc_stored;

        // TOC checksum: stored in the heap, computed over the compressed
        // TOC. The XML states the algorithm; the header is the fallback.
        let checksum = toc.child("checksum");
        let toc_style = checksum
            .and_then(|c| c.attr("style"))
            .map_or(header_style, |s| s.to_ascii_lowercase());
        if options.verify
            && let Some(c) = checksum
            && let Some(mut hasher) = Hasher::by_name(&toc_style)
        {
            let offset = num_of(c, "offset").unwrap_or(0);
            let size = num_of(c, "size").unwrap_or(0);
            let at = heap
                .checked_add(offset)
                .filter(|at| size <= 64 && at.checked_add(size).is_some_and(|e| e <= total))
                .ok_or_else(|| invalid("TOC checksum lies outside the archive"))?;
            let mut want = vec![0u8; size as usize];
            dev.read_at(at, &mut want)?;
            hasher.update(&packed);
            if hasher.finish() != want {
                return Err(invalid("TOC checksum mismatch"));
            }
        }
        drop(packed);

        let signatures = toc
            .elements()
            .filter(|e| e.name == "signature" || e.name == "x-signature")
            .map(|e| Signature {
                element: e.name.clone(),
                style: e.attr("style").unwrap_or("").to_owned(),
                offset: num_of(e, "offset").unwrap_or(0),
                size: num_of(e, "size").unwrap_or(0),
                certificates: count_certificates(e),
            })
            .collect();

        let mut xar = Xar {
            version,
            toc_style,
            heap,
            size: total,
            verify: options.verify,
            tree: Tree::new("xar"),
            signatures,
        };
        xar.build_tree(toc)?;
        Ok(xar)
    }

    fn build_tree(&mut self, toc: &Element) -> Result<()> {
        // `<file id>` -> node, and hard links waiting for their original.
        let mut ids: HashMap<String, usize> = HashMap::new();
        let mut links: Vec<(usize, String)> = Vec::new();
        // Depth is bounded by the XML parser; the walk itself is a loop.
        let mut stack: Vec<(&Element, usize)> =
            toc.children_named("file").map(|f| (f, 0usize)).collect();
        stack.reverse();
        while let Some((file, parent)) = stack.pop() {
            let Some(name_el) = file.child("name") else {
                continue;
            };
            let name = if name_el.attr("enctype") == Some("base64") {
                match base64(&name_el.text()) {
                    Some(b) => String::from_utf8_lossy(&b).into_owned(),
                    None => continue,
                }
            } else {
                name_el.text()
            };
            if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
                continue;
            }
            let ty = file.child("type");
            let ty_text = ty.map(|t| t.text()).unwrap_or_default();
            let kind = match ty_text.trim() {
                "file" | "hardlink" | "" => EntryKind::Regular,
                "directory" => EntryKind::Dir,
                "symlink" => EntryKind::Symlink,
                "fifo" => EntryKind::Fifo,
                "character special" => EntryKind::Char,
                "block special" => EntryKind::Block,
                "socket" => EntryKind::Socket,
                _ => EntryKind::Unknown,
            };
            let Some(node) = self.tree.child(parent, &name)? else {
                continue;
            };
            let mode = text_of(file, "mode")
                .and_then(|m| u32::from_str_radix(&m, 8).ok())
                .map_or(if kind == EntryKind::Dir { 0o755 } else { 0o644 }, |m| {
                    (m & 0o7777) as u16
                });
            let mut meta = Meta::new(kind, mode);
            meta.uid = num_of(file, "uid").unwrap_or(0) as u32;
            meta.gid = num_of(file, "gid").unwrap_or(0) as u32;
            let time = |n: &str| text_of(file, n).map_or(0, |t| timestamp(&t));
            meta.mtime = time("mtime");
            meta.atime = time("atime");
            meta.ctime = time("ctime");
            let mut data = Data::default();
            match kind {
                EntryKind::Regular => {
                    if let Some(d) = file.child("data") {
                        let m = member_of(d);
                        meta.size = m.plain;
                        data.member = Some(m);
                    }
                }
                EntryKind::Symlink => meta.link = Some(text_of(file, "link").unwrap_or_default()),
                EntryKind::Char | EntryKind::Block => {
                    if let Some(d) = file.child("device") {
                        meta.rdev = crate::fs::devnum::encode_devnum(
                            num_of(d, "major").unwrap_or(0) as u32,
                            num_of(d, "minor").unwrap_or(0) as u32,
                        );
                    }
                }
                _ => {}
            }
            data.eas = file
                .children_named("ea")
                .filter_map(|ea| Some((text_of(ea, "name")?, member_of(ea))))
                .collect();
            if !self.tree.set(node, meta, data) {
                continue;
            }
            if let Some(id) = file.attr("id") {
                ids.insert(id.to_owned(), node);
            }
            if ty_text.trim() == "hardlink"
                && let Some(to) = ty.and_then(|t| t.attr("link"))
                && to != "original"
            {
                links.push((node, to.to_owned()));
            }
            let at = stack.len();
            stack.extend(file.children_named("file").map(|f| (f, node)));
            stack[at..].reverse();
        }
        for (node, id) in links {
            let Some(&target) = ids.get(&id) else {
                continue;
            };
            let target = self.tree.primary(target);
            if target == node || self.tree.meta(target).kind != EntryKind::Regular {
                continue;
            }
            let m = self.tree.meta_mut(target);
            m.nlink = m.nlink.saturating_add(1);
            self.tree.meta_mut(node).primary = Some(target);
        }
        Ok(())
    }

    /// The header's format version (1; 0 for archives of early xar).
    pub fn version(&self) -> u16 {
        self.version
    }

    /// The TOC checksum algorithm, lower-case: `none`, `sha1`, `md5`,
    /// `sha256`, `sha512` or whatever name the archive carries.
    pub fn toc_checksum_style(&self) -> &str {
        &self.toc_style
    }

    /// The TOC's signatures, unverified.
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// Encoding of a file's data as the TOC names it (for instance
    /// `application/x-gzip`); `None` for a file without data.
    pub fn encoding(&self, path: &str) -> Result<Option<&str>> {
        let i = self.tree.regular(path)?;
        Ok(self
            .tree
            .data(i)
            .member
            .as_ref()
            .map(|m| m.encoding.as_str()))
    }

    /// Pick the codec and set up the decoder for a heap member.
    fn inflater(&self, dev: &mut dyn BlockDevice, m: &Member) -> Result<Inflater> {
        let start = self
            .heap
            .checked_add(m.offset)
            .filter(|s| s.checked_add(m.stored).is_some_and(|e| e <= self.size))
            .ok_or_else(|| invalid("member lies outside the archive"))?;
        let mut head = [0u8; 6];
        let n = m.stored.min(6) as usize;
        dev.read_at(start, &mut head[..n])?;
        let sniffed = Codec::sniff(&head[..n]);
        let codec = match m.encoding.to_ascii_lowercase().as_str() {
            "application/octet-stream" => Codec::Stored,
            // xar's "gzip" is a zlib stream; accept a real gzip one too.
            "application/x-gzip" | "application/gzip" | "application/zlib" => {
                if sniffed == Some(Codec::Gzip) {
                    Codec::Gzip
                } else {
                    Codec::Zlib
                }
            }
            "application/x-bzip2" => Codec::Bzip2,
            // xar 1.5 wrote raw `.lzma`; later versions and Apple's write
            // an xz container under the same name.
            "application/x-lzma" => {
                if sniffed == Some(Codec::Xz) {
                    Codec::Xz
                } else {
                    Codec::Lzma
                }
            }
            "application/x-xz" => Codec::Xz,
            "application/zstd" | "application/x-zstd" => Codec::Zstd,
            other => {
                return Err(Error::Unsupported(format!(
                    "xar: member encoding {other:?}"
                )));
            }
        };
        Inflater::new("xar", codec, start, m.stored, m.plain)
    }

    fn checks(&self, m: &Member) -> Option<Checks> {
        if !self.verify {
            return None;
        }
        let arm = |s: &Option<Sum>| {
            let (style, want) = s.as_ref()?;
            Some((Hasher::by_name(style)?, want.clone()))
        };
        Some(Checks {
            archived: arm(&m.archived),
            extracted: arm(&m.extracted),
            next: 0,
        })
    }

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

    /// Open a seekable reader on a regular file.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let i = self.tree.regular(path)?;
        let len = self.tree.meta(i).size;
        let (inf, checks) = match &self.tree.data(i).member {
            Some(m) if len > 0 => (Some(self.inflater(dev, m)?), self.checks(m)),
            _ => (None, None),
        };
        Ok(FileReader {
            dev,
            inf,
            checks,
            len,
            pos: 0,
        })
    }

    /// The target of a symbolic link.
    pub fn read_symlink(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        self.tree.symlink(path)
    }

    /// Extended attributes of a path, decoded and checksum-verified.
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let i = self.tree.lookup(path)?;
        let eas = &self.tree.data(i).eas;
        let mut out = Vec::with_capacity(eas.len());
        for (name, m) in eas {
            if m.plain > MAX_EA {
                return Err(invalid(format_args!(
                    "extended attribute {name:?} is larger than {MAX_EA} bytes"
                )));
            }
            let mut value = Vec::new();
            if m.plain > 0 {
                let mut r = FileReader {
                    inf: Some(self.inflater(dev, m)?),
                    dev: &mut *dev,
                    checks: self.checks(m),
                    len: m.plain,
                    pos: 0,
                };
                io::Read::read_to_end(&mut r, &mut value)?;
            }
            out.push(XattrPair {
                name: name.clone(),
                value,
            });
        }
        Ok(out)
    }
}

fn count_certificates(e: &Element) -> usize {
    // KeyInfo/X509Data/X509Certificate; the nesting is shallow and bounded
    // by the parser's depth limit.
    let mut n = 0;
    let mut stack = vec![e];
    while let Some(e) = stack.pop() {
        if e.name == "X509Certificate" {
            n += 1;
        }
        stack.extend(e.elements());
    }
    n
}

/// Checksums still being accumulated by a reader that has only read
/// forward from the start.
struct Checks {
    archived: Option<(Hasher, Vec<u8>)>,
    extracted: Option<(Hasher, Vec<u8>)>,
    /// Offset the next sequential read starts at.
    next: u64,
}

/// A seekable file (or extended attribute) stored as one heap member.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    /// `None` for an empty file.
    inf: Option<Inflater>,
    checks: Option<Checks>,
    len: u64,
    pos: u64,
}

impl io::Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(inf) = self.inf.as_mut() else {
            return Ok(0);
        };
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        // A read out of sequence ends checksum verification for good: the
        // stream would be decoded, and its input seen, a second time.
        if self.checks.as_ref().is_some_and(|c| c.next != self.pos) {
            self.checks = None;
        }
        let want = (self.len - self.pos).min(buf.len() as u64) as usize;
        let mut archived = self.checks.as_mut().and_then(|c| c.archived.as_mut());
        let mut tap = |b: &[u8]| {
            if let Some((h, _)) = archived.as_mut() {
                h.update(b);
            }
        };
        let n = inf
            .read_at(self.dev, self.pos, &mut buf[..want], &mut tap)
            .map_err(stream::to_io)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "xar: member data ends before its declared length",
            ));
        }
        self.pos += n as u64;
        if let Some(c) = self.checks.as_mut() {
            if let Some((h, _)) = c.extracted.as_mut() {
                h.update(&buf[..n]);
            }
            c.next = self.pos;
        }
        if self.pos == self.len
            && let Some(c) = self.checks.take()
        {
            let mut archived = c.archived;
            inf.drain(self.dev, &mut |b| {
                if let Some((h, _)) = archived.as_mut() {
                    h.update(b);
                }
            })
            .map_err(stream::to_io)?;
            for (sum, what) in [(archived, "archived"), (c.extracted, "extracted")] {
                if let Some((h, want)) = sum
                    && h.finish() != want
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("xar: {what} checksum mismatch"),
                    ));
                }
            }
        }
        Ok(n)
    }
}

impl io::Seek for FileReader<'_> {
    fn seek(&mut self, from: io::SeekFrom) -> io::Result<u64> {
        self.pos = stream::seek_to(self.pos, self.len, from)?;
        Ok(self.pos)
    }
}

impl crate::fs::FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

readonly_filesystem!(Xar, "xar", xattrs);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(timestamp("1970-01-01T00:00:00Z"), 0);
        assert_eq!(timestamp("2023-11-14T22:13:20Z"), 1_700_000_000);
        assert_eq!(timestamp("2000-02-29T12:00:00"), 951_825_600);
        assert_eq!(timestamp(" 2024-12-31T23:59:59.5Z "), 1_735_689_599);
        // Before the epoch, past 2106, and nonsense.
        assert_eq!(timestamp("1900-01-01T00:00:00Z"), 0);
        assert_eq!(timestamp("2200-01-01T00:00:00Z"), u32::MAX);
        assert_eq!(timestamp("2023-13-01T00:00:00Z"), 0);
        assert_eq!(timestamp("yesterday"), 0);
        assert_eq!(timestamp(""), 0);
    }

    #[test]
    fn base64_names() {
        assert_eq!(base64("aGVsbG8=").as_deref(), Some(&b"hello"[..]));
        assert_eq!(base64("aGVs\nbG8").as_deref(), Some(&b"hello"[..]));
        assert_eq!(base64("/+8=").as_deref(), Some(&[0xff, 0xef][..]));
        assert_eq!(base64("").as_deref(), Some(&[][..]));
        assert_eq!(base64("a*b"), None);
    }
}
