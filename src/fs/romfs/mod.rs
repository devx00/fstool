//! Read Linux romfs (`-rom1fs-`) images.
//!
//! The layout is the one documented in the kernel's
//! `Documentation/filesystems/romfs.rst`: every multi-byte field is
//! big-endian and every structure starts on a 16-byte boundary.
//!
//! ```text
//! superblock   "-rom1fs-" | full size | checksum | volume name (NUL, padded to 16)
//! file header  next | spec.info | size | checksum | name (NUL, padded to 16) | data
//! ```
//!
//! The low four bits of `next` carry the file type (bits 0-2) and the
//! executable flag (bit 3). `spec.info` is the link destination for hard
//! links, the first entry for directories and `major << 16 | minor` for
//! device nodes. romfs stores no owner, permission bits or timestamps, so
//! the reader reports the values the Linux driver synthesises.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Romfs, "romfs");

const MAGIC: &[u8; 8] = b"-rom1fs-";
/// Size of the fixed part of the superblock and of every file header.
const HEADER: u64 = 16;
/// Every structure is aligned to this many bytes.
const ALIGN: u64 = 16;
const OFFSET_MASK: u32 = !0xf;
const TYPE_MASK: u32 = 7;
const EXEC: u32 = 8;
/// Bytes of the superblock covered by its checksum.
const CHECKSUM_SPAN: u64 = 512;
/// Longest accepted volume or file name. The Linux driver stops at 128;
/// `genromfs` writes whatever the host tree holds, so allow a full path.
const MAX_NAME: usize = 4096;
/// Name bytes fetched per device read.
const NAME_CHUNK: usize = 64;
/// Longest accepted chain of hard links pointing at hard links.
const MAX_LINK_HOPS: usize = 16;
/// Longest accepted symbolic link target.
const MAX_SYMLINK: u64 = 4096;
/// Block size the Linux driver reports for romfs.
const BLOCK_SIZE: u32 = 1024;
/// Name limit the Linux driver reports for romfs.
const NAME_MAX: u32 = 128;

const TYPE_HARD_LINK: u32 = 0;
const TYPE_DIR: u32 = 1;
const TYPE_REGULAR: u32 = 2;
const TYPE_SYMLINK: u32 = 3;
const TYPE_BLOCK: u32 = 4;
const TYPE_CHAR: u32 = 5;
const TYPE_SOCKET: u32 = 6;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("romfs: {reason}"))
}

fn be32(buf: &[u8], off: usize) -> u32 {
    let mut word = [0; 4];
    if let Some(src) = buf.get(off..off.saturating_add(4)) {
        word.copy_from_slice(src);
    }
    u32::from_be_bytes(word)
}

/// One file header as stored, before hard-link resolution.
struct Header {
    /// Offset of the next header in the same directory; 0 ends the chain.
    next: u64,
    ty: u32,
    exec: bool,
    spec: u32,
    size: u32,
    name: Vec<u8>,
    /// Header plus padded name: the distance from the header to its data.
    meta: u64,
}

/// A resolved (never a hard link) file.
struct Node {
    attrs: FileAttrs,
    /// First directory entry (directories only).
    first: u64,
    /// Offset of the file body.
    data: u64,
}

/// An opened romfs image.
pub struct Romfs {
    size: u64,
    root: u64,
    volume: String,
}

/// Whether the device starts with the romfs magic.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < HEADER {
        return Ok(false);
    }
    let mut magic = [0; 8];
    dev.read_at(0, &mut magic)?;
    Ok(&magic == MAGIC)
}

/// Open a romfs image; see [`Romfs::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Romfs> {
    Romfs::open(dev)
}

impl Romfs {
    /// Open a romfs image and validate its superblock. The image may be
    /// followed by padding or unrelated data, but must fit in the device.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let total = dev.total_size();
        if total < HEADER {
            return Err(invalid("device too small"));
        }
        let mut sb = [0; HEADER as usize];
        dev.read_at(0, &mut sb)?;
        if &sb[..8] != MAGIC {
            return Err(invalid("bad magic"));
        }
        let size = u64::from(be32(&sb, 8));
        if size > total {
            return Err(invalid("image is larger than its device"));
        }
        // Superblock, at least one name block and the root header.
        if size < HEADER * 3 {
            return Err(invalid("image too small"));
        }
        let span = size.min(CHECKSUM_SPAN) as usize & !3;
        let mut head = [0; CHECKSUM_SPAN as usize];
        let head = &mut head[..span];
        dev.read_at(0, head)?;
        let sum = head.chunks_exact(4).fold(0u32, |sum, word| {
            sum.wrapping_add(u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
        });
        if sum != 0 {
            return Err(invalid("superblock checksum mismatch"));
        }
        let mut fs = Self {
            size,
            root: 0,
            volume: String::new(),
        };
        let (name, padded) = fs.name(dev, HEADER)?;
        fs.volume = String::from_utf8_lossy(&name).into_owned();
        fs.root = HEADER + padded;
        if fs.header(dev, fs.root)?.ty != TYPE_DIR {
            return Err(invalid("root is not a directory"));
        }
        Ok(fs)
    }

    /// Volume name from the superblock.
    pub fn volume_name(&self) -> &str {
        &self.volume
    }

    /// Size in bytes of the image as recorded in the superblock.
    pub fn image_size(&self) -> u64 {
        self.size
    }

    fn stats(&self) -> crate::fs::StatFs {
        crate::fs::StatFs {
            block_size: BLOCK_SIZE,
            blocks: self.size.div_ceil(u64::from(BLOCK_SIZE)),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: 0,
            inodes_free: 0,
            name_max: NAME_MAX,
        }
    }

    /// Read `buf` at `off`, refusing anything outside the declared image.
    fn read(&self, dev: &mut dyn BlockDevice, off: u64, buf: &mut [u8]) -> Result<()> {
        match off.checked_add(buf.len() as u64) {
            Some(end) if end <= self.size => dev.read_at(off, buf),
            _ => Err(invalid("read past the end of the image")),
        }
    }

    /// Read the NUL-terminated name at `off`. Returns the name and the
    /// length of its 16-byte-padded on-disk form.
    fn name(&self, dev: &mut dyn BlockDevice, off: u64) -> Result<(Vec<u8>, u64)> {
        let mut name = Vec::new();
        let mut pos = off;
        while name.len() < MAX_NAME {
            let mut chunk = [0; NAME_CHUNK];
            let n = self.size.saturating_sub(pos).min(NAME_CHUNK as u64) as usize;
            if n == 0 {
                break;
            }
            let chunk = &mut chunk[..n];
            self.read(dev, pos, chunk)?;
            if let Some(end) = chunk.iter().position(|&b| b == 0) {
                name.extend_from_slice(&chunk[..end]);
                let padded = (name.len() as u64 + 1).next_multiple_of(ALIGN);
                return Ok((name, padded));
            }
            name.extend_from_slice(chunk);
            pos += n as u64;
        }
        Err(invalid("unterminated name"))
    }

    fn header(&self, dev: &mut dyn BlockDevice, off: u64) -> Result<Header> {
        if !off.is_multiple_of(ALIGN) || off < HEADER * 2 {
            return Err(invalid("misplaced file header"));
        }
        let mut raw = [0; HEADER as usize];
        self.read(dev, off, &mut raw)?;
        let next = be32(&raw, 0);
        let (name, padded) = self.name(dev, off + HEADER)?;
        Ok(Header {
            next: u64::from(next & OFFSET_MASK),
            ty: next & TYPE_MASK,
            exec: next & EXEC != 0,
            spec: be32(&raw, 4),
            size: be32(&raw, 8),
            name,
            meta: HEADER + padded,
        })
    }

    /// Load the file whose header is at `off`, following hard links.
    fn node(&self, dev: &mut dyn BlockDevice, mut off: u64) -> Result<Node> {
        let mut hops = 0;
        let h = loop {
            let h = self.header(dev, off)?;
            if h.ty != TYPE_HARD_LINK {
                break h;
            }
            hops += 1;
            if hops > MAX_LINK_HOPS {
                return Err(invalid("hard link loop"));
            }
            off = u64::from(h.spec & OFFSET_MASK);
        };
        // The modes are the ones the Linux driver assigns per type.
        let (kind, mut mode) = match h.ty {
            TYPE_DIR => (EntryKind::Dir, 0o644),
            TYPE_REGULAR => (EntryKind::Regular, 0o644),
            TYPE_SYMLINK => (EntryKind::Symlink, 0o777),
            TYPE_BLOCK => (EntryKind::Block, 0o600),
            TYPE_CHAR => (EntryKind::Char, 0o600),
            TYPE_SOCKET => (EntryKind::Socket, 0o644),
            _ => (EntryKind::Fifo, 0o644),
        };
        if h.exec && matches!(kind, EntryKind::Dir | EntryKind::Regular) {
            mode |= 0o111;
        }
        let data = off + h.meta;
        let size = match kind {
            EntryKind::Regular | EntryKind::Symlink => {
                let size = u64::from(h.size);
                if size > self.size.saturating_sub(data) {
                    return Err(invalid("file body extends past the image"));
                }
                size
            }
            // A directory occupies only its header, as in the Linux driver.
            EntryKind::Dir => h.meta,
            _ => 0,
        };
        let rdev = if matches!(kind, EntryKind::Block | EntryKind::Char) {
            // Stored as major << 16 | minor; reported in Linux dev_t layout.
            let (major, minor) = (h.spec >> 16, h.spec & 0xffff);
            (major << 8) | (minor & 0xff) | ((minor & !0xff) << 12)
        } else {
            0
        };
        Ok(Node {
            attrs: FileAttrs {
                kind,
                mode,
                uid: 0,
                gid: 0,
                size,
                blocks: if kind == EntryKind::Dir {
                    0
                } else {
                    size.div_ceil(512)
                },
                nlink: 1,
                atime: 0,
                mtime: 0,
                ctime: 0,
                rdev,
                // Header offsets fit: the image size is a 32-bit field.
                inode: off as u32,
            },
            first: if kind == EntryKind::Dir {
                u64::from(h.spec & OFFSET_MASK)
            } else {
                0
            },
            data,
        })
    }

    /// Walk the entry chain of `dir`, `.` and `..` included. The callback
    /// receives each entry's header offset and returns `false` to stop.
    fn visit_dir(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Node,
        mut f: impl FnMut(&mut dyn BlockDevice, u64, Header) -> Result<bool>,
    ) -> Result<()> {
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("romfs: not a directory".into()));
        }
        // Brent's cycle detection: constant memory, and a looping chain is
        // caught within a small multiple of the loop length.
        let mut off = dir.first;
        let (mut mark, mut power, mut steps) = (off, 1u64, 0u64);
        while off != 0 {
            let h = self.header(dev, off)?;
            let next = h.next;
            if !f(dev, off, h)? {
                break;
            }
            off = next;
            if off == mark {
                return Err(invalid("directory chain loop"));
            }
            steps += 1;
            if steps == power {
                mark = off;
                power = power.saturating_mul(2);
                steps = 0;
            }
        }
        Ok(())
    }

    /// Resolve a path. Hard links (the stored `.` and `..` included) are
    /// followed; symbolic links are not.
    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let mut node = self.node(dev, self.root)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let mut found = None;
            self.visit_dir(dev, &node, |_, off, h| {
                if h.name == part.as_bytes() {
                    found = Some(off);
                }
                Ok(found.is_none())
            })?;
            let off =
                found.ok_or_else(|| Error::InvalidArgument(format!("romfs: missing {path:?}")))?;
            node = self.node(dev, off)?;
        }
        Ok(node)
    }

    /// List children and their metadata. Hard links report the file they
    /// resolve to; symbolic links are not followed.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut entries = Vec::new();
        self.visit_dir(dev, &dir, |dev, off, h| {
            if h.name != b"." && h.name != b".." {
                let a = self.node(dev, off)?.attrs;
                entries.push(DirEntry {
                    name: String::from_utf8_lossy(&h.name).into_owned(),
                    kind: a.kind,
                    inode: a.inode,
                    size: if a.kind == EntryKind::Regular {
                        a.size
                    } else {
                        0
                    },
                });
            }
            Ok(true)
        })?;
        Ok(entries)
    }

    /// Open a streaming, seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "romfs: expected a regular file".into(),
            ));
        }
        Ok(FileReader {
            dev,
            start: node.data,
            len: node.attrs.size,
            pos: 0,
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "romfs: expected a symbolic link".into(),
            ));
        }
        if node.attrs.size == 0 || node.attrs.size > MAX_SYMLINK {
            return Err(invalid("invalid symbolic link length"));
        }
        let mut buf = vec![0; node.attrs.size as usize];
        self.read(dev, node.data, &mut buf)?;
        if buf.contains(&0) {
            return Err(invalid("NUL in symbolic link"));
        }
        String::from_utf8(buf)
            .map_err(|_| Error::Unsupported("romfs: non-UTF-8 symbolic link".into()))
    }
}

/// A seekable romfs file. Bodies are stored contiguously and uncompressed,
/// so reads go straight to the device.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    start: u64,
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
            // `start + len` was checked against the image size on open.
            self.dev
                .read_at(self.start + self.pos, &mut buf[..n])
                .map_err(io::Error::other)?;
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
            io::Error::new(io::ErrorKind::InvalidInput, "romfs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
