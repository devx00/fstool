//! Plumbing shared by the `rpm`, `deb` and `xar` readers, each of which
//! includes this file as a private submodule (`#[path]`), so any one of the
//! three features builds on its own.
//!
//! * [`Inflater`]: a forward cursor over one compressed extent of the
//!   device. Reading at increasing offsets decodes the stream once; a
//!   backward seek that leaves the current output window starts over.
//! * [`Tree`]: the directory tree built from member paths, with the
//!   attribute and listing logic common to the three formats.

// Each including reader uses its own subset of this file.
#![allow(dead_code)]

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs};
use crate::{Error, Result};
use std::collections::HashMap;
use std::io;

/// Compressed input fetched from the device per call.
const IN_CHUNK: usize = 64 * 1024;
/// Decoded output window; grown when a codec asks for a larger step.
const OUT_CHUNK: usize = 64 * 1024;
/// Largest window a codec may ask for.
const OUT_MAX: usize = 4 * 1024 * 1024;
/// Most nodes a tree may hold.
const MAX_NODES: usize = 1 << 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Codec {
    Stored,
    Gzip,
    Zlib,
    Bzip2,
    Xz,
    Lzma,
    Zstd,
}

impl Codec {
    /// Recognise a compressed stream by its first bytes. `.lzma` (alone)
    /// and zlib have no real magic, so they are matched last and only by
    /// their header sanity rules.
    pub(super) fn sniff(p: &[u8]) -> Option<Codec> {
        if p.starts_with(&[0x1f, 0x8b]) {
            Some(Codec::Gzip)
        } else if p.starts_with(b"\xfd7zXZ\0") {
            Some(Codec::Xz)
        } else if p.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            Some(Codec::Zstd)
        } else if p.len() >= 4 && p.starts_with(b"BZh") && (b'1'..=b'9').contains(&p[3]) {
            Some(Codec::Bzip2)
        } else if p.len() >= 2
            && p[0] & 0x0f == 8
            && p[0] >> 4 <= 7
            && (u16::from(p[0]) << 8 | u16::from(p[1])) % 31 == 0
        {
            Some(Codec::Zlib)
        } else if p.len() >= 13 && p[0] < 225 && p[4] <= 0x20 && p[1] == 0 {
            // Properties byte in range and a dictionary of at most 512 MiB
            // whose low byte is zero (every encoder writes 2^n or 3*2^n).
            Some(Codec::Lzma)
        } else {
            None
        }
    }

    fn feature(self) -> &'static str {
        match self {
            Codec::Stored => "",
            Codec::Gzip | Codec::Zlib => "gzip",
            Codec::Bzip2 => "bzip2",
            Codec::Xz => "xz",
            Codec::Lzma => "lzma",
            Codec::Zstd => "zstd",
        }
    }
}

/// What one codec call did.
struct Step {
    consumed: usize,
    written: usize,
    end: bool,
    /// The codec stopped for want of output room rather than input.
    output_full: bool,
}

#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lzma",
    feature = "bzip2"
))]
mod engine {
    use super::{Codec, Step};
    use crate::{Error, Result};
    use compcol::{Decoder, Status};

    pub(super) struct Engine(Box<dyn Decoder + Send>);

    impl Engine {
        pub(super) fn new(kind: &'static str, codec: Codec) -> Result<Engine> {
            // compcol's xz, lzma and zstd decoders refuse a dictionary or
            // window above their configured limit (128, 64 and 128 MiB by
            // default), so an untrusted header cannot size the allocation.
            let dec: Box<dyn Decoder + Send> = match codec {
                #[cfg(feature = "gzip")]
                Codec::Gzip => Box::new(compcol::gzip::Decoder::new()),
                #[cfg(feature = "gzip")]
                Codec::Zlib => Box::new(compcol::zlib::Decoder::new()),
                #[cfg(feature = "bzip2")]
                Codec::Bzip2 => Box::new(compcol::bzip2::Decoder::new()),
                #[cfg(feature = "xz")]
                Codec::Xz => Box::new(compcol::xz::Decoder::new()),
                #[cfg(feature = "lzma")]
                Codec::Lzma => Box::new(compcol::lzma::Decoder::new()),
                #[cfg(feature = "zstd")]
                Codec::Zstd => Box::new(compcol::zstd::Decoder::new()),
                #[allow(unreachable_patterns)]
                other => return Err(super::disabled(kind, other)),
            };
            Ok(Engine(dec))
        }

        pub(super) fn step(
            &mut self,
            kind: &'static str,
            input: &[u8],
            output: &mut [u8],
            finishing: bool,
        ) -> Result<Step> {
            let (p, status) = if finishing {
                self.0.finish(output)
            } else {
                self.0.decode(input, output)
            }
            .map_err(|e| Error::InvalidImage(format!("{kind}: corrupt compressed data: {e}")))?;
            Ok(Step {
                consumed: p.consumed,
                written: p.written,
                end: status == Status::StreamEnd,
                output_full: status == Status::OutputFull,
            })
        }
    }
}

#[cfg(not(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lzma",
    feature = "bzip2"
)))]
mod engine {
    use super::{Codec, Step};
    use crate::Result;

    pub(super) enum Engine {}

    impl Engine {
        pub(super) fn new(kind: &'static str, codec: Codec) -> Result<Engine> {
            Err(super::disabled(kind, codec))
        }

        pub(super) fn step(
            &mut self,
            _: &'static str,
            _: &[u8],
            _: &mut [u8],
            _: bool,
        ) -> Result<Step> {
            match *self {}
        }
    }
}

use engine::Engine;

fn disabled(kind: &'static str, codec: Codec) -> Error {
    let f = codec.feature();
    Error::Unsupported(format!(
        "{kind}: {f} compression is disabled; rebuild fstool with `--features {f}`"
    ))
}

/// A forward cursor over the decoded form of `len` bytes at `start`.
pub(super) struct Inflater {
    kind: &'static str,
    codec: Codec,
    start: u64,
    len: u64,
    /// Most decoded bytes the stream may produce.
    limit: u64,
    engine: Option<Engine>,
    /// Compressed bytes fetched from the device so far.
    fed: u64,
    ibuf: Vec<u8>,
    i_lo: usize,
    i_hi: usize,
    obuf: Vec<u8>,
    o_lo: usize,
    o_hi: usize,
    /// Decoded offset of `obuf[0]`.
    base: u64,
    ended: bool,
}

impl Inflater {
    /// `start..start + len` must lie inside the device. Fails with
    /// `Unsupported` when the codec's Cargo feature is off.
    pub(super) fn new(
        kind: &'static str,
        codec: Codec,
        start: u64,
        len: u64,
        limit: u64,
    ) -> Result<Inflater> {
        let engine = match codec {
            Codec::Stored => None,
            c => Some(Engine::new(kind, c)?),
        };
        Ok(Inflater {
            kind,
            codec,
            start,
            len,
            limit,
            engine,
            fed: 0,
            ibuf: Vec::new(),
            i_lo: 0,
            i_hi: 0,
            obuf: Vec::new(),
            o_lo: 0,
            o_hi: 0,
            base: 0,
            ended: false,
        })
    }

    fn bad(&self, what: &str) -> Error {
        Error::InvalidImage(format!("{}: {what}", self.kind))
    }

    fn rewind(&mut self) -> Result<()> {
        self.engine = Some(Engine::new(self.kind, self.codec)?);
        self.fed = 0;
        self.i_lo = 0;
        self.i_hi = 0;
        self.o_lo = 0;
        self.o_hi = 0;
        self.base = 0;
        self.ended = false;
        Ok(())
    }

    /// Fetch the next compressed chunk, keeping any unconsumed tail.
    fn feed(&mut self, dev: &mut dyn BlockDevice, tap: &mut dyn FnMut(&[u8])) -> Result<()> {
        if self.ibuf.is_empty() {
            self.ibuf = vec![0; 2 * IN_CHUNK];
        }
        self.ibuf.copy_within(self.i_lo..self.i_hi, 0);
        self.i_hi -= self.i_lo;
        self.i_lo = 0;
        let room = self.ibuf.len() - self.i_hi;
        let n = (self.len - self.fed).min(room.min(IN_CHUNK) as u64) as usize;
        let at = self
            .start
            .checked_add(self.fed)
            .ok_or_else(|| self.bad("offset overflow"))?;
        let dst = &mut self.ibuf[self.i_hi..self.i_hi + n];
        dev.read_at(at, dst)?;
        tap(dst);
        self.i_hi += n;
        self.fed += n as u64;
        Ok(())
    }

    /// Decode the next window. `Ok(false)` at the end of the stream.
    fn fill(&mut self, dev: &mut dyn BlockDevice, tap: &mut dyn FnMut(&[u8])) -> Result<bool> {
        if self.obuf.is_empty() {
            self.obuf = vec![0; OUT_CHUNK];
        }
        self.base += self.o_hi as u64;
        self.o_lo = 0;
        self.o_hi = 0;
        loop {
            if self.ended {
                return Ok(false);
            }
            if self.i_lo == self.i_hi && self.fed < self.len {
                self.feed(dev, tap)?;
            }
            let finishing = self.i_lo == self.i_hi;
            let kind = self.kind;
            let Some(engine) = self.engine.as_mut() else {
                return Err(self.bad("no decoder"));
            };
            let s = engine.step(
                kind,
                &self.ibuf[self.i_lo..self.i_hi],
                &mut self.obuf,
                finishing,
            )?;
            self.i_lo = self.i_lo.saturating_add(s.consumed).min(self.i_hi);
            self.ended = s.end;
            if s.written > 0 {
                self.o_hi = s.written.min(self.obuf.len());
                if self.base.saturating_add(self.o_hi as u64) > self.limit {
                    return Err(self.bad("compressed data expands past its declared size"));
                }
                return Ok(true);
            }
            if s.end {
                return Ok(false);
            }
            if s.consumed > 0 {
                continue;
            }
            // No progress at all: more room, more input, or give up.
            if s.output_full && self.obuf.len() < OUT_MAX {
                let n = self.obuf.len() * 2;
                self.obuf.resize(n, 0);
            } else if !finishing && self.fed < self.len && self.i_hi - self.i_lo <= IN_CHUNK {
                self.feed(dev, tap)?;
            } else if finishing {
                return Err(self.bad("compressed data is truncated"));
            } else {
                return Err(self.bad("decoder made no progress"));
            }
        }
    }

    /// Read decoded bytes at `pos`; `Ok(0)` at or past the end. `tap` sees
    /// every compressed byte as it is first fetched (for a stored extent,
    /// the bytes returned), in order as long as the caller reads forward.
    pub(super) fn read_at(
        &mut self,
        dev: &mut dyn BlockDevice,
        pos: u64,
        buf: &mut [u8],
        tap: &mut dyn FnMut(&[u8]),
    ) -> Result<usize> {
        if self.codec == Codec::Stored {
            if pos >= self.len {
                return Ok(0);
            }
            let n = (self.len - pos).min(buf.len() as u64) as usize;
            let at = self
                .start
                .checked_add(pos)
                .ok_or_else(|| self.bad("offset overflow"))?;
            dev.read_at(at, &mut buf[..n])?;
            tap(&buf[..n]);
            return Ok(n);
        }
        if pos < self.base {
            self.rewind()?;
        }
        loop {
            let end = self.base + self.o_hi as u64;
            if pos < end {
                self.o_lo = (pos - self.base) as usize;
                let n = (self.o_hi - self.o_lo).min(buf.len());
                buf[..n].copy_from_slice(&self.obuf[self.o_lo..self.o_lo + n]);
                self.o_lo += n;
                return Ok(n);
            }
            if !self.fill(dev, tap)? {
                return Ok(0);
            }
        }
    }

    /// Pass whatever compressed input was not fetched yet through `tap`
    /// (bytes after the end of the compressed stream).
    pub(super) fn drain(
        &mut self,
        dev: &mut dyn BlockDevice,
        tap: &mut dyn FnMut(&[u8]),
    ) -> Result<()> {
        if self.codec == Codec::Stored {
            return Ok(());
        }
        while self.fed < self.len {
            self.i_lo = self.i_hi;
            self.feed(dev, tap)?;
        }
        self.i_lo = self.i_hi;
        Ok(())
    }
}

/// `io::Read` over an [`Inflater`], starting at `pos`.
pub(super) struct Cursor<'a> {
    pub(super) inf: &'a mut Inflater,
    pub(super) dev: &'a mut dyn BlockDevice,
    pub(super) pos: u64,
    pub(super) tap: &'a mut dyn FnMut(&[u8]),
}

impl io::Read for Cursor<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self
            .inf
            .read_at(self.dev, self.pos, buf, self.tap)
            .map_err(to_io)?;
        self.pos += n as u64;
        Ok(n)
    }
}

pub(super) fn to_io(e: Error) -> io::Error {
    match e {
        Error::Io(e) => e,
        e => io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
    }
}

/// Resolve a `SeekFrom` against a file of `len` bytes at `pos`.
pub(super) fn seek_to(pos: u64, len: u64, from: io::SeekFrom) -> io::Result<u64> {
    let new = match from {
        io::SeekFrom::Start(x) => i128::from(x),
        io::SeekFrom::Current(x) => i128::from(pos) + i128::from(x),
        io::SeekFrom::End(x) => i128::from(len) + i128::from(x),
    };
    u64::try_from(new).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid offset"))
}

/// Metadata of one tree node.
#[derive(Debug, Clone)]
pub(super) struct Meta {
    pub(super) kind: EntryKind,
    pub(super) mode: u16,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) size: u64,
    pub(super) atime: u32,
    pub(super) mtime: u32,
    pub(super) ctime: u32,
    pub(super) rdev: u32,
    /// Symbolic link target.
    pub(super) link: Option<String>,
    /// For a hard link: the node that carries the data and the identity.
    pub(super) primary: Option<usize>,
    /// Names sharing this file (set on every member of a link set).
    pub(super) nlink: u32,
}

impl Meta {
    pub(super) fn new(kind: EntryKind, mode: u16) -> Meta {
        Meta {
            kind,
            mode,
            uid: 0,
            gid: 0,
            size: 0,
            atime: 0,
            mtime: 0,
            ctime: 0,
            rdev: 0,
            link: None,
            primary: None,
            nlink: 1,
        }
    }
}

/// Clamp a 64-bit timestamp into the 32-bit field of [`FileAttrs`].
pub(super) fn time32(t: u64) -> u32 {
    u32::try_from(t).unwrap_or(u32::MAX)
}

struct Node<D> {
    name: String,
    parent: u32,
    children: Vec<u32>,
    /// False for a directory no member describes.
    explicit: bool,
    meta: Meta,
    data: D,
}

/// A directory tree with per-node format data `D`.
pub(super) struct Tree<D> {
    kind: &'static str,
    nodes: Vec<Node<D>>,
    index: HashMap<(u32, String), u32>,
}

impl<D: Default> Tree<D> {
    pub(super) fn new(kind: &'static str) -> Tree<D> {
        Tree {
            kind,
            nodes: vec![Node {
                name: String::new(),
                parent: 0,
                children: Vec::new(),
                explicit: false,
                meta: Meta::new(EntryKind::Dir, 0o755),
                data: D::default(),
            }],
            index: HashMap::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.nodes.len()
    }

    /// The child `name` of `parent`, created as an implicit directory when
    /// missing. `None` when `parent` is a member that is not a directory.
    pub(super) fn child(&mut self, parent: usize, name: &str) -> Result<Option<usize>> {
        let Some(p) = self.nodes.get(parent) else {
            return Ok(None);
        };
        if p.meta.kind != EntryKind::Dir {
            return Ok(None);
        }
        let key = (parent as u32, name.to_owned());
        if let Some(&i) = self.index.get(&key) {
            return Ok(Some(i as usize));
        }
        if self.nodes.len() >= MAX_NODES {
            return Err(Error::InvalidImage(format!(
                "{}: more than {MAX_NODES} entries",
                self.kind
            )));
        }
        let i = self.nodes.len();
        self.nodes.push(Node {
            name: name.to_owned(),
            parent: parent as u32,
            children: Vec::new(),
            explicit: false,
            meta: Meta::new(EntryKind::Dir, 0o755),
            data: D::default(),
        });
        self.nodes[parent].children.push(i as u32);
        self.index.insert(key, i as u32);
        Ok(Some(i))
    }

    /// The node at `path` (relative to the root; `.` and empty components
    /// are dropped, `..` climbs but never above the root), creating the
    /// directories on the way.
    pub(super) fn insert(&mut self, path: &str) -> Result<Option<usize>> {
        let mut at = 0usize;
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => at = self.nodes[at].parent as usize,
                name => match self.child(at, name)? {
                    Some(i) => at = i,
                    None => return Ok(None),
                },
            }
        }
        Ok(Some(at))
    }

    /// Describe node `i`. A member never replaces a directory that already
    /// has children with a non-directory, nor the root with one.
    pub(super) fn set(&mut self, i: usize, meta: Meta, data: D) -> bool {
        let Some(n) = self.nodes.get_mut(i) else {
            return false;
        };
        if meta.kind != EntryKind::Dir && (i == 0 || !n.children.is_empty()) {
            return false;
        }
        n.meta = meta;
        n.data = data;
        n.explicit = true;
        true
    }

    pub(super) fn find(&self, path: &str) -> Option<usize> {
        let mut at = 0usize;
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => at = self.nodes[at].parent as usize,
                name => {
                    // Borrowed lookup would need a two-part key type; the
                    // allocation is per component of a caller's path.
                    at = *self.index.get(&(at as u32, name.to_owned()))? as usize;
                }
            }
        }
        Some(at)
    }

    pub(super) fn lookup(&self, path: &str) -> Result<usize> {
        self.find(path)
            .ok_or_else(|| Error::InvalidArgument(format!("{}: no such entry {path:?}", self.kind)))
    }

    pub(super) fn meta(&self, i: usize) -> &Meta {
        &self.nodes[i].meta
    }

    pub(super) fn meta_mut(&mut self, i: usize) -> &mut Meta {
        &mut self.nodes[i].meta
    }

    pub(super) fn data(&self, i: usize) -> &D {
        &self.nodes[i].data
    }

    pub(super) fn data_mut(&mut self, i: usize) -> &mut D {
        &mut self.nodes[i].data
    }

    pub(super) fn is_explicit(&self, i: usize) -> bool {
        self.nodes[i].explicit
    }

    /// The node a hard link resolves to (itself otherwise).
    pub(super) fn primary(&self, i: usize) -> usize {
        match self.nodes[i].meta.primary {
            Some(p) if p < self.nodes.len() => p,
            _ => i,
        }
    }

    pub(super) fn attrs(&self, i: usize) -> FileAttrs {
        let p = self.primary(i);
        let n = &self.nodes[p];
        let m = &n.meta;
        let nlink = if m.kind == EntryKind::Dir {
            let dirs = n
                .children
                .iter()
                .filter(|&&c| self.nodes[c as usize].meta.kind == EntryKind::Dir)
                .count();
            2u32.saturating_add(dirs as u32)
        } else {
            m.nlink
        };
        let size = match m.kind {
            EntryKind::Regular => m.size,
            EntryKind::Symlink => m.link.as_ref().map_or(0, |l| l.len() as u64),
            _ => 0,
        };
        FileAttrs {
            kind: m.kind,
            mode: m.mode & 0o7777,
            uid: m.uid,
            gid: m.gid,
            size,
            blocks: size.div_ceil(512),
            nlink,
            atime: m.atime,
            mtime: m.mtime,
            ctime: m.ctime,
            rdev: m.rdev,
            inode: p as u32 + 1,
        }
    }

    pub(super) fn list(&self, path: &str) -> Result<Vec<DirEntry>> {
        let i = self.lookup(path)?;
        let n = &self.nodes[i];
        if n.meta.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument(format!(
                "{}: {path:?} is not a directory",
                self.kind
            )));
        }
        Ok(n.children
            .iter()
            .map(|&c| {
                let a = self.attrs(c as usize);
                DirEntry {
                    name: self.nodes[c as usize].name.clone(),
                    inode: a.inode,
                    kind: a.kind,
                    size: if a.kind == EntryKind::Regular {
                        a.size
                    } else {
                        0
                    },
                }
            })
            .collect())
    }

    /// The node at `path`, which must be a regular file; hard links are
    /// resolved.
    pub(super) fn regular(&self, path: &str) -> Result<usize> {
        let i = self.primary(self.lookup(path)?);
        if self.nodes[i].meta.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(format!(
                "{}: {path:?} is not a regular file",
                self.kind
            )));
        }
        Ok(i)
    }

    pub(super) fn symlink(&self, path: &str) -> Result<String> {
        let m = &self.nodes[self.lookup(path)?].meta;
        match (&m.link, m.kind) {
            (Some(t), EntryKind::Symlink) => Ok(t.clone()),
            _ => Err(Error::InvalidArgument(format!(
                "{}: {path:?} is not a symbolic link",
                self.kind
            ))),
        }
    }

    pub(super) fn stats(&self, bytes: u64) -> crate::fs::StatFs {
        crate::fs::StatFs {
            block_size: 512,
            blocks: bytes.div_ceil(512),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: self.nodes.len() as u64,
            inodes_free: 0,
            name_max: 255,
        }
    }
}

/// A seekable regular file stored as `len` decoded bytes at `start` of an
/// [`Inflater`]'s stream.
pub(super) struct SliceReader<'a> {
    pub(super) inf: &'a mut Inflater,
    pub(super) dev: &'a mut dyn BlockDevice,
    pub(super) start: u64,
    pub(super) len: u64,
    pub(super) pos: u64,
}

impl io::Read for SliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (self.len - self.pos).min(buf.len() as u64) as usize;
        let at = self
            .start
            .checked_add(self.pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "offset overflow"))?;
        let n = self
            .inf
            .read_at(self.dev, at, &mut buf[..want], &mut |_| {})
            .map_err(to_io)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "member data ends before its declared size",
            ));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl io::Seek for SliceReader<'_> {
    fn seek(&mut self, from: io::SeekFrom) -> io::Result<u64> {
        self.pos = seek_to(self.pos, self.len, from)?;
        Ok(self.pos)
    }
}

impl crate::fs::FileReadHandle for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}
