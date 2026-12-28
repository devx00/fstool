//! Read-only Microsoft Virtual Hard Disk (`conectix`, `.vhd`) images.
//!
//! Supported: fixed, dynamic and differencing disks; the footer at the end
//! of the file, its copy at offset 0, and the 511-byte footer written by
//! Virtual PC before 2004; footer and dynamic-header checksums; the block
//! allocation table with per-block sector bitmaps; parent locators
//! `W2ru`, `W2ku`, `Wi2r`, `Wi2k`, `MacX` and `Mac ` (alias record: the
//! target file name is extracted); differencing chains of any depth.
//!
//! A differencing disk needs its parent. Three ways to supply it:
//!
//! * [`open_path`] walks the chain itself. Parent names come from the
//!   locators and the header's parent name; they are looked up relative
//!   to the directory of the child image. An absolute locator is tried
//!   by its file name in that directory only — an untrusted image must
//!   not steer the reader to arbitrary host paths. A candidate is
//!   accepted when its unique id equals the child's parent id.
//! * [`open_with`] with [`Options::parent`]: an already opened [`Vhd`];
//!   its unique id (and, on request, timestamp) is checked.
//! * [`open_with`] with [`Options::parent_device`]: any block device,
//!   taken on trust.
//!
//! [`inspect`] reports what a caller needs to find the parent on its own
//! (ids, parent name, decoded locators) without opening the disk.
//!
//! In a block of a dynamic or differencing disk a clear sector-bitmap
//! bit means "not stored here": the sector reads from the parent, or as
//! zeros when there is none.

use super::{BlockDevice, FileBackend};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const SECTOR: u64 = 512;
const COOKIE: &[u8; 8] = b"conectix";
const SPARSE_COOKIE: &[u8; 8] = b"cxsparse";
const UNALLOCATED: u32 = 0xFFFF_FFFF;
/// Largest block the reader accepts (the format default is 2 MiB).
const MAX_BLOCK: u64 = 1 << 30;
/// Largest parent locator payload read.
const MAX_LOCATOR: u32 = 64 << 10;
/// Longest differencing chain [`open_path`] follows.
const MAX_CHAIN: usize = 1024;

fn invalid(what: &str) -> Error {
    Error::InvalidImage(format!("VHD: {what}"))
}

fn be32(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_be_bytes)
}

fn be64(b: &[u8], off: usize) -> u64 {
    b.get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_be_bytes)
}

fn uuid(b: &[u8], off: usize) -> [u8; 16] {
    b.get(off..off + 16)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0; 16])
}

/// Ones' complement of the byte sum, the checksum field itself excluded.
fn checksum(b: &[u8], field: usize) -> u32 {
    let sum = b
        .iter()
        .enumerate()
        .filter(|(i, _)| !(field..field + 4).contains(i))
        .fold(0u32, |s, (_, &v)| s.wrapping_add(u32::from(v)));
    !sum
}

/// Disk type recorded in the footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskType {
    Fixed,
    Dynamic,
    Differencing,
}

/// One decoded parent locator of a differencing disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentLocator {
    /// Platform code: `W2ru`, `W2ku`, `Wi2r`, `Wi2k`, `MacX` or `Mac `.
    pub platform: [u8; 4],
    /// The parent path or URL as stored. For `Mac ` this is the target
    /// file name taken from the alias record.
    pub path: String,
}

/// Header facts of an image, available without its parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub disk_type: DiskType,
    /// Guest-visible size in bytes (the footer's current size).
    pub size: u64,
    pub unique_id: [u8; 16],
    /// Creation time, seconds since 2000-01-01 00:00 UTC.
    pub timestamp: u32,
    pub creator_application: [u8; 4],
    /// The footer was the 511-byte variant.
    pub short_footer: bool,
    /// Block size in bytes; `None` for a fixed disk.
    pub block_size: Option<u32>,
    /// Differencing disks: unique id of the parent.
    pub parent_unique_id: Option<[u8; 16]>,
    /// Differencing disks: the parent's modification time as recorded by
    /// the creator, seconds since 2000-01-01 00:00 UTC.
    pub parent_timestamp: u32,
    /// Differencing disks: parent file name from the dynamic header.
    pub parent_name: String,
    pub parent_locators: Vec<ParentLocator>,
}

struct Parsed {
    info: Info,
    /// Byte offset of the BAT and the number of entries that matter.
    bat: Option<(u64, u64)>,
}

/// A checksum-valid footer at `offset`, `len` bytes long.
fn footer_at(dev: &mut dyn BlockDevice, offset: u64, len: usize) -> Option<[u8; 512]> {
    let mut f = [0u8; 512];
    dev.read_at(offset, f.get_mut(..len)?).ok()?;
    (f.starts_with(COOKIE) && checksum(&f, 64) == be32(&f, 64)).then_some(f)
}

/// Locate the footer: `(bytes, footer length, found at the end)`.
fn find_footer(dev: &mut dyn BlockDevice) -> Result<Option<([u8; 512], u64, bool)>> {
    let len = dev.total_size();
    let mut cookie_seen = false;
    let mut probe = |dev: &mut dyn BlockDevice, off: u64| {
        let mut c = [0u8; 8];
        let hit = dev.read_at(off, &mut c).is_ok() && &c == COOKIE;
        cookie_seen |= hit;
        hit
    };
    // The end of the file first; dynamic and differencing disks also
    // keep a copy in the first sector.
    let places = [
        (len.checked_sub(512), 512usize, true),
        (len.checked_sub(511), 511, true),
        (Some(0).filter(|_| len >= 512), 512, false),
    ];
    for (offset, size, at_end) in places {
        if let Some(offset) = offset
            && probe(dev, offset)
            && let Some(f) = footer_at(dev, offset, size)
        {
            return Ok(Some((f, if at_end { size as u64 } else { 0 }, at_end)));
        }
    }
    if cookie_seen {
        return Err(invalid("footer checksum mismatch"));
    }
    Ok(None)
}

/// Whether `dev` carries a VHD footer at its end or a footer copy at its
/// start. Cheap: reads at most three 8-byte cookies.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let len = dev.total_size();
    let mut c = [0u8; 8];
    for off in [len.checked_sub(512), len.checked_sub(511), Some(0)]
        .into_iter()
        .flatten()
    {
        if len - off >= 8 && dev.read_at(off, &mut c).is_ok() && &c == COOKIE {
            return Ok(true);
        }
    }
    Ok(false)
}

fn utf16(bytes: &[u8], big: bool) -> String {
    let units = bytes.chunks_exact(2).map(|c| {
        let pair = [c[0], c[1]];
        if big {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        }
    });
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .take_while(|&c| c != '\0')
        .collect()
}

fn decode_locator(platform: &[u8; 4], data: &[u8]) -> Option<String> {
    let text = match platform {
        b"W2ru" | b"W2ku" => utf16(data, false),
        // Deprecated ANSI paths.
        b"Wi2r" | b"Wi2k" => data
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| char::from(b))
            .collect(),
        b"MacX" => {
            let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
            String::from_utf8_lossy(data.get(..end)?).into_owned()
        }
        // Alias record: the target's file name is a Pascal string at 50.
        b"Mac " => {
            let n = usize::from(*data.get(50)?).min(63);
            crate::macroman::decode(data.get(51..51 + n)?)
        }
        _ => return None,
    };
    (!text.is_empty()).then_some(text)
}

fn parse(dev: &mut dyn BlockDevice) -> Result<Parsed> {
    let len = dev.total_size();
    let (f, footer_len, at_end) = find_footer(dev)?.ok_or_else(|| invalid("no conectix footer"))?;
    if be32(&f, 12) >> 16 != 1 {
        return Err(Error::Unsupported(format!(
            "VHD: file format version {:#x}",
            be32(&f, 12)
        )));
    }
    let disk_type = match be32(&f, 60) {
        2 => DiskType::Fixed,
        3 => DiskType::Dynamic,
        4 => DiskType::Differencing,
        other => {
            return Err(Error::Unsupported(format!("VHD: disk type {other}")));
        }
    };
    let size = be64(&f, 48);
    let mut info = Info {
        disk_type,
        size,
        unique_id: uuid(&f, 68),
        timestamp: be32(&f, 24),
        creator_application: [f[28], f[29], f[30], f[31]],
        short_footer: footer_len == 511,
        block_size: None,
        parent_unique_id: None,
        parent_timestamp: 0,
        parent_name: String::new(),
        parent_locators: Vec::new(),
    };
    if disk_type == DiskType::Fixed {
        if !at_end || size > len - footer_len {
            return Err(invalid("fixed disk is shorter than its declared size"));
        }
        return Ok(Parsed { info, bat: None });
    }
    let header_off = be64(&f, 16);
    let mut h = [0u8; 1024];
    if header_off.checked_add(1024).is_none_or(|end| end > len) {
        return Err(invalid("dynamic header lies outside the image"));
    }
    dev.read_at(header_off, &mut h)?;
    if !h.starts_with(SPARSE_COOKIE) {
        return Err(invalid("missing cxsparse dynamic header"));
    }
    if checksum(&h, 36) != be32(&h, 36) {
        return Err(invalid("dynamic header checksum mismatch"));
    }
    if be32(&h, 24) >> 16 != 1 {
        return Err(Error::Unsupported(format!(
            "VHD: dynamic header version {:#x}",
            be32(&h, 24)
        )));
    }
    let table = be64(&h, 16);
    let entries = u64::from(be32(&h, 28));
    let block = u64::from(be32(&h, 32));
    if !(SECTOR..=MAX_BLOCK).contains(&block) || !block.is_power_of_two() {
        return Err(invalid("unsupported block size"));
    }
    let needed = size.div_ceil(block);
    if needed > entries {
        return Err(invalid("block allocation table is smaller than the disk"));
    }
    if needed
        .checked_mul(4)
        .and_then(|n| n.checked_add(table))
        .is_none_or(|end| end > len)
    {
        return Err(invalid("block allocation table lies outside the image"));
    }
    info.block_size = Some(block as u32);
    if disk_type == DiskType::Differencing {
        info.parent_unique_id = Some(uuid(&h, 40));
        info.parent_timestamp = be32(&h, 56);
        info.parent_name = utf16(&h[64..576], true);
        for entry in h[576..768].chunks_exact(24) {
            let platform = [entry[0], entry[1], entry[2], entry[3]];
            let length = be32(entry, 8);
            let offset = be64(entry, 16);
            if platform == [0; 4] || length == 0 || length > MAX_LOCATOR {
                continue;
            }
            if offset
                .checked_add(u64::from(length))
                .is_none_or(|end| end > len)
            {
                continue;
            }
            let mut data = vec![0u8; length as usize];
            dev.read_at(offset, &mut data)?;
            if let Some(path) = decode_locator(&platform, &data) {
                info.parent_locators.push(ParentLocator { platform, path });
            }
        }
    }
    Ok(Parsed {
        info,
        bat: Some((table, needed)),
    })
}

/// Read the footer and dynamic header without opening the disk.
pub fn inspect(dev: &mut dyn BlockDevice) -> Result<Info> {
    Ok(parse(dev)?.info)
}

/// Inputs an image cannot supply itself.
#[derive(Default)]
pub struct Options {
    parent: Option<Box<dyn BlockDevice>>,
    parent_ids: Option<([u8; 16], u32)>,
    strict_timestamp: bool,
}

impl Options {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parent of a differencing disk. Its unique id must equal the
    /// child's parent id.
    pub fn parent(mut self, parent: Vhd) -> Self {
        self.parent_ids = Some((parent.info.unique_id, parent.info.timestamp));
        self.parent = Some(Box::new(parent));
        self
    }

    /// Parent of a differencing disk as an arbitrary device presenting
    /// the parent's guest-visible bytes. No identity check is possible.
    pub fn parent_device(mut self, parent: Box<dyn BlockDevice>) -> Self {
        self.parent_ids = None;
        self.parent = Some(parent);
        self
    }

    /// Also require the child's parent timestamp to equal the parent's
    /// footer timestamp. Off by default: creators record the parent
    /// file's modification time there, which legitimately differs.
    pub fn strict_parent_timestamp(mut self, strict: bool) -> Self {
        self.strict_timestamp = strict;
        self
    }
}

struct Sparse {
    bat: Vec<u32>,
    block: u64,
    bitmap_bytes: u64,
    /// Block whose sector bitmap is in `bitmap`.
    cached: Option<u64>,
    bitmap: Vec<u8>,
}

/// Read-only guest view of a VHD image.
pub struct Vhd {
    dev: Box<dyn BlockDevice>,
    parent: Option<Box<dyn BlockDevice>>,
    sparse: Option<Sparse>,
    info: Info,
    cursor: u64,
}

impl std::fmt::Debug for Vhd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vhd")
            .field("info", &self.info)
            .field("has_parent", &self.parent.is_some())
            .finish_non_exhaustive()
    }
}

/// Open a fixed or dynamic disk. A differencing disk is refused with
/// [`Error::Unsupported`]; use [`open_with`] or [`open_path`].
pub fn open(dev: Box<dyn BlockDevice>) -> Result<Vhd> {
    open_with(dev, Options::default())
}

/// Open `dev`, taking the parent of a differencing disk from `options`.
pub fn open_with(mut dev: Box<dyn BlockDevice>, options: Options) -> Result<Vhd> {
    let Parsed { info, bat } = parse(dev.as_mut())?;
    let parent = if info.disk_type == DiskType::Differencing {
        let parent = options.parent.ok_or_else(|| {
            Error::Unsupported(format!(
                "VHD: differencing disk needs its parent {:?}; pass it through vhd::Options or use vhd::open_path",
                info.parent_name
            ))
        })?;
        if let Some((id, timestamp)) = options.parent_ids {
            if Some(id) != info.parent_unique_id {
                return Err(invalid("parent unique id does not match"));
            }
            if options.strict_timestamp && timestamp != info.parent_timestamp {
                return Err(invalid("parent timestamp does not match"));
            }
        }
        Some(parent)
    } else {
        None
    };
    let sparse = match (bat, info.block_size) {
        (Some((offset, entries)), Some(block)) => {
            let block = u64::from(block);
            // `entries * 4` was checked against the device size.
            let mut raw = vec![0u8; (entries * 4) as usize];
            dev.read_at(offset, &mut raw)?;
            let bitmap_bytes = (block / SECTOR).div_ceil(8).next_multiple_of(SECTOR);
            Some(Sparse {
                bat: raw
                    .chunks_exact(4)
                    .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
                block,
                bitmap_bytes,
                cached: None,
                bitmap: vec![0; bitmap_bytes as usize],
            })
        }
        _ => None,
    };
    Ok(Vhd {
        dev,
        parent,
        sparse,
        info,
        cursor: 0,
    })
}

/// File names worth trying for the parent of `info`, most specific first.
fn parent_candidates(dir: &Path, info: &Info) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    let names = info
        .parent_locators
        .iter()
        .map(|l| (l.platform, l.path.clone()))
        .chain(std::iter::once((*b"name", info.parent_name.clone())));
    for (platform, raw) in names {
        let mut path = raw.replace('\\', "/");
        if &platform == b"MacX"
            && let Some(rest) = path.strip_prefix("file://")
        {
            let rest = rest.find('/').and_then(|i| rest.get(i..)).unwrap_or(rest);
            path = percent_decode(rest);
        }
        let absolute = path.starts_with('/') || path.as_bytes().get(1) == Some(&b':');
        if !absolute && !path.is_empty() {
            add(dir.join(&path));
        }
        if let Some(base) = path.rsplit('/').next().filter(|b| !b.is_empty())
            && base != "."
            && base != ".."
        {
            add(dir.join(base));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let hex = |k: usize| b.get(k).and_then(|&d| char::from(d).to_digit(16));
        if let (b'%', Some(hi), Some(lo)) = (c, hex(i + 1), hex(i + 2)) {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Open an image file and, for a differencing disk, its whole parent
/// chain (see the module documentation for how parents are found).
pub fn open_path(path: impl AsRef<Path>) -> Result<Vhd> {
    // Collect the chain child-first, then stack it up from the base.
    let mut chain: Vec<(Box<dyn BlockDevice>, Info)> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut current = path.as_ref().to_path_buf();
    let mut dev: Box<dyn BlockDevice> = Box::new(FileBackend::open_read_only(&current)?);
    let mut info = inspect(dev.as_mut())?;
    loop {
        seen.push(std::fs::canonicalize(&current)?);
        if seen.len() > MAX_CHAIN {
            return Err(invalid("differencing chain is too long"));
        }
        let Some(parent_id) = info.parent_unique_id else {
            chain.push((dev, info));
            break;
        };
        let dir = current.parent().unwrap_or(Path::new("")).to_path_buf();
        let mut found = None;
        for candidate in parent_candidates(&dir, &info) {
            if !candidate.is_file() {
                continue;
            }
            let Ok(real) = std::fs::canonicalize(&candidate) else {
                continue;
            };
            if seen.contains(&real) {
                continue;
            }
            let Ok(file) = FileBackend::open_read_only(&candidate) else {
                continue;
            };
            let mut pdev: Box<dyn BlockDevice> = Box::new(file);
            if let Ok(pinfo) = inspect(pdev.as_mut())
                && pinfo.unique_id == parent_id
            {
                found = Some((candidate, pdev, pinfo));
                break;
            }
        }
        let (ppath, pdev, pinfo) = found.ok_or_else(|| {
            Error::InvalidImage(format!(
                "VHD: parent {:?} of {} not found next to it (or its unique id differs)",
                info.parent_name,
                current.display()
            ))
        })?;
        chain.push((dev, info));
        current = ppath;
        dev = pdev;
        info = pinfo;
    }
    let mut below: Option<Vhd> = None;
    while let Some((dev, _)) = chain.pop() {
        let options = match below.take() {
            Some(parent) => Options::new().parent(parent),
            None => Options::new(),
        };
        below = Some(open_with(dev, options)?);
    }
    below.ok_or_else(|| invalid("empty chain"))
}

/// Fill `buf` with parent data at `offset`, zeros where there is none.
fn read_parent(
    parent: &mut Option<Box<dyn BlockDevice>>,
    offset: u64,
    buf: &mut [u8],
) -> Result<()> {
    let Some(parent) = parent else {
        buf.fill(0);
        return Ok(());
    };
    let have = parent
        .total_size()
        .saturating_sub(offset)
        .min(buf.len() as u64) as usize;
    let (head, tail) = buf.split_at_mut(have);
    if !head.is_empty() {
        parent.read_at(offset, head)?;
    }
    tail.fill(0);
    Ok(())
}

impl Vhd {
    /// Header facts of this image.
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// Whether the child's recorded parent timestamp equals `parent`'s
    /// footer timestamp.
    pub fn parent_timestamp_matches(&self, parent: &Info) -> bool {
        self.info.parent_timestamp == parent.timestamp
    }
}

impl BlockDevice for Vhd {
    fn block_size(&self) -> u32 {
        SECTOR as u32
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
        let Some(s) = &mut self.sparse else {
            return self.dev.read_at(offset, buf);
        };
        while !buf.is_empty() {
            let index = offset / s.block;
            let in_block = offset % s.block;
            let n = (s.block - in_block).min(buf.len() as u64) as usize;
            let (chunk, rest) = buf.split_at_mut(n);
            let entry = usize::try_from(index)
                .ok()
                .and_then(|i| s.bat.get(i).copied())
                .unwrap_or(UNALLOCATED);
            if entry == UNALLOCATED {
                read_parent(&mut self.parent, offset, chunk)?;
            } else {
                let start = u64::from(entry) * SECTOR;
                if s.cached != Some(index) {
                    s.cached = None;
                    self.dev.read_at(start, &mut s.bitmap)?;
                    s.cached = Some(index);
                }
                let data = start + s.bitmap_bytes;
                let present = |sector: u64| {
                    s.bitmap
                        .get((sector / 8) as usize)
                        .is_some_and(|b| b & (0x80 >> (sector % 8)) != 0)
                };
                // Runs of sectors with the same bitmap state.
                let end = in_block + n as u64;
                let mut pos = in_block;
                while pos < end {
                    let here = present(pos / SECTOR);
                    let mut run_end = (pos / SECTOR + 1) * SECTOR;
                    while run_end < end && present(run_end / SECTOR) == here {
                        run_end += SECTOR;
                    }
                    let run_end = run_end.min(end);
                    let part = chunk
                        .get_mut((pos - in_block) as usize..(run_end - in_block) as usize)
                        .ok_or_else(|| invalid("internal range"))?;
                    if here {
                        self.dev.read_at(data + pos, part)?;
                    } else {
                        read_parent(&mut self.parent, index * s.block + pos, part)?;
                    }
                    pos = run_end;
                }
            }
            offset += n as u64;
            buf = rest;
        }
        Ok(())
    }
}

impl Read for Vhd {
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

impl Seek for Vhd {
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

impl Write for Vhd {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locators_decode() {
        let w: Vec<u8> = ".\\base.vhd"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_locator(b"W2ru", &w).unwrap(), ".\\base.vhd");
        assert_eq!(
            decode_locator(b"Wi2k", b"C:\\x\\base.vhd\0junk").unwrap(),
            "C:\\x\\base.vhd"
        );
        let mut alias = vec![0u8; 150];
        alias[50] = 8;
        alias[51..59].copy_from_slice(b"base.vhd");
        assert_eq!(decode_locator(b"Mac ", &alias).unwrap(), "base.vhd");
        assert_eq!(decode_locator(b"Mac ", &alias[..52]), None);
        assert_eq!(decode_locator(b"????", b"x"), None);

        let info = Info {
            disk_type: DiskType::Differencing,
            size: 0,
            unique_id: [0; 16],
            timestamp: 0,
            creator_application: *b"test",
            short_footer: false,
            block_size: None,
            parent_unique_id: Some([1; 16]),
            parent_timestamp: 0,
            parent_name: "D:\\vm\\name.vhd".into(),
            parent_locators: vec![
                ParentLocator {
                    platform: *b"W2ru",
                    path: "..\\up\\rel.vhd".into(),
                },
                ParentLocator {
                    platform: *b"W2ku",
                    path: "C:\\abs\\win.vhd".into(),
                },
                ParentLocator {
                    platform: *b"MacX",
                    path: "file://localhost/Vol/my%20disk.vhd".into(),
                },
            ],
        };
        let dir = Path::new("d");
        assert_eq!(
            parent_candidates(dir, &info),
            [
                "d/../up/rel.vhd",
                "d/rel.vhd",
                "d/win.vhd",
                "d/my disk.vhd",
                "d/name.vhd"
            ]
            .map(PathBuf::from)
        );
    }

    #[test]
    fn checksum_is_ones_complement_sum() {
        let mut b = [0u8; 512];
        b[0] = 1;
        b[100] = 2;
        b[64..68].copy_from_slice(&[0xFF; 4]);
        assert_eq!(checksum(&b, 64), !3);
    }
}
