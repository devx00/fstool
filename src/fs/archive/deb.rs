//! Read Debian binary packages (`.deb`, `.udeb`).
//!
//! Format 2.x (`deb(5)`) is a System V `ar` archive whose members are, in
//! order:
//!
//! ```text
//! debian-binary      "2.0\n" (any 2.x minor is accepted)
//! control.tar[.gz|.xz|.zst|.bz2|.lzma]   package metadata
//! data.tar[.gz|.xz|.zst|.bz2|.lzma]      the filesystem tree
//! ```
//!
//! Further members (names starting with `_`, signatures, ...) are ignored.
//! The old format (`deb-old(5)`, `0.939000`) is not an `ar` archive: a
//! version line, a line holding the decimal length of the gzipped control
//! tarball, that tarball, and the gzipped data tarball up to the end.
//!
//! The filesystem view has the data tarball's tree as its root and the
//! control tarball's members under `/DEBIAN/`, as in an unpacked
//! `dpkg-deb --raw-extract` directory. Both tarballs are walked once when
//! the package is opened; file reads then decode through a cursor kept per
//! tarball, so reading files in archive order decompresses each tarball
//! once more and a backward seek starts its stream over.

use super::rpm_deb_xar_stream as stream;

use crate::block::BlockDevice;
use crate::fs::tar::{EntryKind as TarKind, TarStreamReader};
use crate::fs::{DirEntry, EntryKind, FileAttrs, XattrPair};
use crate::{Error, Result};
use stream::{Codec, Cursor, Inflater, Meta, SliceReader, Tree, time32};

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER: u64 = 60;
/// Most `ar` members examined.
const MAX_MEMBERS: usize = 1024;
/// Longest `debian-binary` member or old-format header line.
const MAX_LINE: usize = 64;
/// Most hard links accepted in one tarball.
const MAX_LINKS: usize = 1 << 20;

fn invalid(what: &str) -> Error {
    Error::InvalidImage(format!("deb: {what}"))
}

/// One member of the outer `ar` archive.
struct Member {
    name: String,
    offset: u64,
    size: u64,
}

/// Where a regular file's bytes are.
#[derive(Default)]
struct Data {
    /// Index into `Deb::parts`.
    part: usize,
    /// Offset of the body in the decoded tarball.
    offset: u64,
    xattrs: Vec<XattrPair>,
}

/// One of the two tarballs.
struct Part {
    codec: Codec,
    inf: Inflater,
}

/// An opened Debian package.
pub struct Deb {
    version: String,
    size: u64,
    tree: Tree<Data>,
    /// `[control, data]`.
    parts: Vec<Part>,
}

/// Metadata of one path, as returned by [`Deb::lookup`].
#[derive(Debug, Clone)]
pub struct Entry {
    pub attrs: FileAttrs,
}

/// Whether the device holds a Debian package: an `ar` archive whose first
/// member is `debian-binary`, or the old format's `0.93…` version line
/// followed by a decimal length line.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let total = dev.total_size();
    if total < 16 {
        return Ok(false);
    }
    let mut head = [0u8; 32];
    let n = total.min(32) as usize;
    dev.read_at(0, &mut head[..n])?;
    let head = &head[..n];
    if head.starts_with(AR_MAGIC) {
        return Ok(n >= 24
            && head[8..].starts_with(b"debian-binary")
            && matches!(head[21], b' ' | b'/'));
    }
    Ok(old_header(head).is_some())
}

/// Parse the old format's two header lines: the version and the control
/// tarball's length; returns them with the offset of the tarball.
fn old_header(head: &[u8]) -> Option<(String, u64, u64)> {
    if !head.starts_with(b"0.93") {
        return None;
    }
    let nl = head.iter().position(|&b| b == b'\n')?;
    let version = std::str::from_utf8(&head[..nl]).ok()?;
    if !version.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let rest = &head[nl + 1..];
    let nl2 = rest.iter().position(|&b| b == b'\n')?;
    let len = std::str::from_utf8(&rest[..nl2]).ok()?;
    if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((
        version.to_owned(),
        len.parse().ok()?,
        (nl + 1 + nl2 + 1) as u64,
    ))
}

/// Open a Debian package; see [`Deb::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Deb> {
    Deb::open(dev)
}

/// Walk the `ar` member chain.
fn ar_members(dev: &mut dyn BlockDevice, total: u64) -> Result<Vec<Member>> {
    let mut out = Vec::new();
    let mut pos = AR_MAGIC.len() as u64;
    while total.saturating_sub(pos) >= AR_HEADER && out.len() < MAX_MEMBERS {
        let mut h = [0u8; AR_HEADER as usize];
        dev.read_at(pos, &mut h)?;
        if &h[58..60] != b"`\n" {
            // dpkg tolerates nothing here, but a trailing blob after the
            // members it needs does not make the package unreadable.
            break;
        }
        let size: u64 = std::str::from_utf8(&h[48..58])
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| invalid("unparseable ar member size"))?;
        let mut offset = pos + AR_HEADER;
        if size > total - offset {
            return Err(invalid("ar member extends past the end of the file"));
        }
        let next = offset + size + (size & 1);
        let raw = String::from_utf8_lossy(&h[..16]);
        let raw = raw.trim_end_matches(' ');
        let mut body = size;
        let name = if let Some(n) = raw.strip_prefix("#1/") {
            // BSD long name: stored in front of the body.
            let n: u64 = n.parse().map_err(|_| invalid("bad ar long name"))?;
            if n > size || n > 4096 {
                return Err(invalid("bad ar long name"));
            }
            let mut buf = vec![0u8; n as usize];
            dev.read_at(offset, &mut buf)?;
            offset += n;
            body -= n;
            String::from_utf8_lossy(&buf)
                .trim_end_matches('\0')
                .to_owned()
        } else {
            raw.strip_suffix('/').unwrap_or(raw).to_owned()
        };
        out.push(Member {
            name,
            offset,
            size: body,
        });
        pos = next;
    }
    Ok(out)
}

/// Pick the codec of a tarball member from its name, letting an
/// unambiguous magic number override it.
fn member_codec(dev: &mut dyn BlockDevice, name: &str, offset: u64, size: u64) -> Result<Codec> {
    let mut head = [0u8; 6];
    let n = size.min(6) as usize;
    dev.read_at(offset, &mut head[..n])?;
    if let Some(c @ (Codec::Gzip | Codec::Xz | Codec::Zstd | Codec::Bzip2)) =
        Codec::sniff(&head[..n])
    {
        return Ok(c);
    }
    let ext = name.rsplit_once(".tar").map_or("", |(_, e)| e);
    match ext {
        "" => Ok(Codec::Stored),
        ".gz" => Ok(Codec::Gzip),
        ".xz" => Ok(Codec::Xz),
        ".zst" => Ok(Codec::Zstd),
        ".bz2" => Ok(Codec::Bzip2),
        ".lzma" => Ok(Codec::Lzma),
        other => Err(Error::Unsupported(format!(
            "deb: unknown member compression {other:?}"
        ))),
    }
}

impl Deb {
    /// Open a package and index both tarballs.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let total = dev.total_size();
        let mut head = [0u8; MAX_LINE];
        let n = total.min(MAX_LINE as u64) as usize;
        dev.read_at(0, &mut head[..n])?;
        let head = &head[..n];

        // (name, offset, size) of the control and data tarballs.
        let (version, control, data) = if head.starts_with(AR_MAGIC) {
            let members = ar_members(dev, total)?;
            let first = members
                .first()
                .filter(|m| m.name == "debian-binary")
                .ok_or_else(|| invalid("first member is not debian-binary"))?;
            if first.size as usize > MAX_LINE {
                return Err(invalid("oversized debian-binary member"));
            }
            let mut v = vec![0u8; first.size as usize];
            dev.read_at(first.offset, &mut v)?;
            let v = String::from_utf8_lossy(&v);
            let version = v.lines().next().unwrap_or("").trim().to_owned();
            if version.split('.').next() != Some("2") {
                return Err(Error::Unsupported(format!(
                    "deb: format version {version:?}"
                )));
            }
            let find = |stem: &str| {
                members
                    .iter()
                    .find(|m| m.name == stem || m.name.starts_with(&format!("{stem}.")))
                    .map(|m| (m.name.clone(), m.offset, m.size))
                    .ok_or_else(|| Error::InvalidImage(format!("deb: no {stem} member")))
            };
            (version, find("control.tar")?, find("data.tar")?)
        } else if let Some((version, len, at)) = old_header(head) {
            let rest = total - at;
            if len > rest {
                return Err(invalid("control archive extends past the end of the file"));
            }
            (
                version,
                ("control.tar.gz".to_owned(), at, len),
                ("data.tar.gz".to_owned(), at + len, rest - len),
            )
        } else {
            return Err(invalid("not a Debian package"));
        };

        let mut parts = Vec::with_capacity(2);
        for (name, offset, size) in [&control, &data] {
            let codec = member_codec(dev, name, *offset, *size)?;
            let inf = Inflater::new("deb", codec, *offset, *size, u64::MAX)?;
            parts.push(Part { codec, inf });
        }
        let mut deb = Deb {
            version,
            size: total,
            tree: Tree::new("deb"),
            parts,
        };
        // Data first, so that a (bogus) `DEBIAN` in the data tarball cannot
        // shadow the control members.
        deb.index(dev, 1, "")?;
        deb.index(dev, 0, "DEBIAN/")?;
        Ok(deb)
    }

    /// Walk tarball `part`, adding its members below `prefix`.
    fn index(&mut self, dev: &mut dyn BlockDevice, part: usize, prefix: &str) -> Result<()> {
        let mut nop = |_: &[u8]| {};
        let mut rd = TarStreamReader::new(Cursor {
            inf: &mut self.parts[part].inf,
            dev,
            pos: 0,
            tap: &mut nop,
        });
        // The 0.93 format kept its control files in a `DEBIAN` directory.
        let place = |path: &str| -> String {
            let rel = path.trim_start_matches(['.', '/']);
            if !prefix.is_empty() && (rel == "DEBIAN" || rel.starts_with("DEBIAN/")) {
                path.to_owned()
            } else {
                format!("{prefix}{path}")
            }
        };
        // Hard links, resolved once every possible target is known.
        let mut links: Vec<(String, String)> = Vec::new();
        while let Some(ent) = rd.next_entry()? {
            let offset = ent.body_offset;
            let e = ent.entry;
            let kind = match e.kind {
                TarKind::Regular => EntryKind::Regular,
                TarKind::Dir => EntryKind::Dir,
                TarKind::Symlink => EntryKind::Symlink,
                TarKind::CharDev => EntryKind::Char,
                TarKind::BlockDev => EntryKind::Block,
                TarKind::Fifo => EntryKind::Fifo,
                TarKind::HardLink => {
                    if links.len() >= MAX_LINKS {
                        return Err(invalid("too many hard links"));
                    }
                    if let Some(t) = e.link_target {
                        links.push((place(&e.path), place(&t)));
                    }
                    continue;
                }
            };
            let Some(node) = self.tree.insert(&place(&e.path))? else {
                continue;
            };
            let mut meta = Meta::new(kind, e.mode);
            meta.uid = e.uid;
            meta.gid = e.gid;
            meta.mtime = time32(e.mtime);
            meta.atime = meta.mtime;
            meta.ctime = meta.mtime;
            match kind {
                EntryKind::Regular => meta.size = e.size,
                EntryKind::Symlink => meta.link = Some(e.link_target.unwrap_or_default()),
                EntryKind::Char | EntryKind::Block => {
                    meta.rdev = crate::fs::devnum::encode_devnum(e.device_major, e.device_minor);
                }
                _ => {}
            }
            let xattrs = e
                .xattrs
                .into_iter()
                .map(|x| XattrPair {
                    name: x.name,
                    value: x.value,
                })
                .collect();
            self.tree.set(
                node,
                meta,
                Data {
                    part,
                    offset,
                    xattrs,
                },
            );
        }
        for (path, target) in links {
            let Some(t) = self.tree.find(&target) else {
                continue;
            };
            let t = self.tree.primary(t);
            if self.tree.meta(t).kind != EntryKind::Regular || !self.tree.is_explicit(t) {
                continue;
            }
            let Some(node) = self.tree.insert(&path)? else {
                continue;
            };
            if node == t {
                continue;
            }
            let mut meta = self.tree.meta(t).clone();
            meta.primary = Some(t);
            if self.tree.set(node, meta, Data::default()) {
                let m = self.tree.meta_mut(t);
                m.nlink = m.nlink.saturating_add(1);
            }
        }
        Ok(())
    }

    /// The package format version: `2.0`, or `0.939000` for the old format.
    pub fn format_version(&self) -> &str {
        &self.version
    }

    /// Compression of the control and data tarballs (`none`, `gzip`, `xz`,
    /// `zstd`, `bzip2` or `lzma`).
    pub fn compression(&self) -> (&'static str, &'static str) {
        let name = |c: Codec| match c {
            Codec::Stored => "none",
            Codec::Gzip | Codec::Zlib => "gzip",
            Codec::Xz => "xz",
            Codec::Zstd => "zstd",
            Codec::Bzip2 => "bzip2",
            Codec::Lzma => "lzma",
        };
        (name(self.parts[0].codec), name(self.parts[1].codec))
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
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let i = self.tree.regular(path)?;
        let len = self.tree.meta(i).size;
        let d = self.tree.data(i);
        let (part, start) = (d.part, d.offset);
        let part = self
            .parts
            .get_mut(part)
            .ok_or_else(|| invalid("bad member"))?;
        Ok(FileReader(SliceReader {
            inf: &mut part.inf,
            dev,
            start,
            len,
            pos: 0,
        }))
    }

    /// The target of a symbolic link.
    pub fn read_symlink(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        self.tree.symlink(path)
    }

    /// Extended attributes recorded in the tarball's PAX headers
    /// (`SCHILY.xattr.*`); dpkg itself never writes any.
    pub fn xattrs(&mut self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let i = self.tree.primary(self.tree.lookup(path)?);
        Ok(self.tree.data(i).xattrs.clone())
    }
}

/// A seekable file inside one of the package's tarballs.
pub struct FileReader<'a>(SliceReader<'a>);

impl std::io::Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl std::io::Seek for FileReader<'_> {
    fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
        self.0.seek(from)
    }
}

impl crate::fs::FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.0.len
    }
}

readonly_filesystem!(Deb, "deb", xattrs);
