//! Sparse extents: hosted (`KDMV`, including compressed streams), ESX
//! redo logs (`COWD`) and space-efficient sparse (seSparse).
//!
//! Every lookup reads one grain directory entry and caches one grain
//! table, so memory does not grow with the virtual size.

use super::descriptor::MAX_DESCRIPTOR;
use crate::block::BlockDevice;
use crate::{Error, Result};

const SECTOR: u64 = 512;
/// 32 MiB, the largest grain accepted; bounds the decompression buffer.
const MAX_GRAIN_SECTORS: u64 = 65536;
/// Entries per grain table; bounds the cached table at 1 MiB.
const MAX_TABLE_ENTRIES: u64 = 131_072;
/// Grains indexed when a stream without a grain directory is scanned.
const MAX_SCANNED_GRAINS: usize = 1 << 22;

pub(super) const HOSTED_MAGIC: &[u8; 4] = b"KDMV";
pub(super) const COWD_MAGIC: &[u8; 4] = b"COWD";
pub(super) const SE_MAGIC: u64 = 0xcafe_babe;
pub(super) const SE_VERSION: u64 = 0x0000_0002_0000_0001;
const SE_VOLATILE_MAGIC: u64 = 0xcafe_cafe;

const FLAG_REDUNDANT: u32 = 1 << 1;
const FLAG_ZERO_GRAIN: u32 = 1 << 2;
const FLAG_MARKERS: u32 = 1 << 17;
const GD_AT_END: u64 = u64::MAX;
const DEFLATE: u16 = 1;
const COWD_TABLE_ENTRIES: u64 = 4096;

const MARKER_FOOTER: u32 = 3;

pub(super) fn le16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u16::from_le_bytes)
}

pub(super) fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

pub(super) fn le64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

fn invalid(what: &str) -> Error {
    Error::InvalidImage(format!("VMDK: {what}"))
}

fn sectors(n: u64) -> Result<u64> {
    n.checked_mul(SECTOR)
        .ok_or_else(|| invalid("sector offset overflows"))
}

/// One grain directory.
#[derive(Clone, Copy)]
struct Dir {
    offset: u64,
    entries: u64,
}

enum Form {
    Hosted {
        zero_grain: bool,
    },
    Cowd,
    Se {
        tables: u64,
        grains: u64,
    },
    /// A stream whose directory is missing: `(first sector, marker offset)`
    /// of every grain found by walking the markers, sorted.
    Scanned(Vec<(u64, u64)>),
}

enum Grain {
    /// Not in this extent: the parent's data, or zeros.
    Hole,
    Zero,
    At(u64),
}

pub(super) struct Sparse {
    dev: Box<dyn BlockDevice>,
    dev_len: u64,
    /// Guest bytes described by the header.
    capacity: u64,
    /// Bytes per grain.
    grain: u64,
    form: Form,
    /// Primary directory, then the redundant one.
    dirs: Vec<Dir>,
    entries_per_table: u64,
    /// 4, or 8 for seSparse.
    entry_size: usize,
    compressed: bool,
    markers: bool,
    /// The cached grain table: directory, index, and whether it exists.
    cached: Option<(usize, u64, bool)>,
    table: Vec<u8>,
    inflated: Option<u64>,
    data: Vec<u8>,
    packed: Vec<u8>,
}

impl Sparse {
    pub fn grain(&self) -> u64 {
        self.grain
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    fn new(
        dev: Box<dyn BlockDevice>,
        capacity_sectors: u64,
        grain_sectors: u64,
        entries_per_table: u64,
        entry_size: usize,
        form: Form,
    ) -> Result<Self> {
        if capacity_sectors == 0
            || !(1..=MAX_GRAIN_SECTORS).contains(&grain_sectors)
            || !(1..=MAX_TABLE_ENTRIES).contains(&entries_per_table)
        {
            return Err(invalid("sparse extent geometry out of range"));
        }
        Ok(Self {
            dev_len: dev.total_size(),
            dev,
            capacity: sectors(capacity_sectors)?,
            grain: grain_sectors * SECTOR,
            form,
            dirs: Vec::new(),
            entries_per_table,
            entry_size,
            compressed: false,
            markers: false,
            cached: None,
            table: Vec::new(),
            inflated: None,
            data: Vec::new(),
            packed: Vec::new(),
        })
    }

    /// Directory entries needed to cover the capacity.
    fn directory_entries(&self) -> u64 {
        // Both factors are bounded by `new`, so the product fits.
        self.capacity
            .div_ceil(self.grain * self.entries_per_table)
            .max(1)
    }

    /// A directory of `entries` entries at `sector`, if it lies in the file.
    fn directory(&self, sector: u64, entries: u64) -> Option<Dir> {
        let offset = sector.checked_mul(SECTOR).filter(|&o| o != 0)?;
        let end = offset.checked_add(entries.checked_mul(self.entry_size as u64)?)?;
        (end <= self.dev_len).then_some(Dir { offset, entries })
    }

    /// Open by magic. Returns the embedded descriptor, if the extent
    /// carries one.
    pub fn open(mut dev: Box<dyn BlockDevice>) -> Result<(Self, Option<Vec<u8>>)> {
        let mut head = [0u8; 16];
        if dev.total_size() < SECTOR {
            return Err(invalid("sparse extent shorter than its header"));
        }
        dev.read_at(0, &mut head)?;
        if head.starts_with(HOSTED_MAGIC) {
            Self::open_hosted(dev)
        } else if head.starts_with(COWD_MAGIC) {
            Ok((Self::open_cowd(dev)?, None))
        } else if le64(&head, 0) == SE_MAGIC {
            Ok((Self::open_se(dev)?, None))
        } else {
            Err(invalid("extent is not a hosted, COWD or seSparse file"))
        }
    }

    fn open_hosted(mut dev: Box<dyn BlockDevice>) -> Result<(Self, Option<Vec<u8>>)> {
        let len = dev.total_size();
        let mut h = [0u8; 512];
        dev.read_at(0, &mut h)?;
        let version = le32(&h, 4);
        if !(1..=3).contains(&version) {
            return Err(Error::Unsupported(format!(
                "VMDK: hosted sparse version {version}"
            )));
        }
        let algorithm = le16(&h, 77);
        if algorithm > DEFLATE {
            return Err(Error::Unsupported(format!(
                "VMDK: grain compression algorithm {algorithm}"
            )));
        }
        let flags = le32(&h, 8);
        let mut gd = le64(&h, 56);
        if gd == GD_AT_END {
            // Footer marker, footer (a copy of the header that knows the
            // directory), end-of-stream marker: the last three sectors.
            let mut f = [0u8; 512];
            if len >= 4 * SECTOR && dev.read_at(len - 2 * SECTOR, &mut f).is_ok() {
                let found = le64(&f, 56);
                if f.starts_with(HOSTED_MAGIC) && found != GD_AT_END {
                    gd = found;
                }
            }
        }
        let descriptor = le64(&h, 28);
        let descriptor_sectors = le64(&h, 36);
        let mut s = Self::new(
            dev,
            le64(&h, 12),
            le64(&h, 20),
            u64::from(le32(&h, 44)),
            4,
            Form::Hosted {
                zero_grain: flags & FLAG_ZERO_GRAIN != 0,
            },
        )?;
        s.compressed = algorithm == DEFLATE;
        s.markers = flags & FLAG_MARKERS != 0;
        let entries = s.directory_entries();
        s.dirs.extend(s.directory(gd, entries));
        if flags & FLAG_REDUNDANT != 0 {
            s.dirs.extend(s.directory(le64(&h, 48), entries));
        }
        if s.dirs.is_empty() {
            if !(s.compressed && s.markers) {
                return Err(invalid("grain directory lies outside the extent"));
            }
            // A stream cut off before its directory was written.
            s.form = Form::Scanned(s.scan(le64(&h, 64))?);
        }
        let text = if descriptor == 0 {
            None
        } else {
            let bytes = sectors(descriptor_sectors)?;
            let start = sectors(descriptor)?;
            if bytes == 0
                || bytes > MAX_DESCRIPTOR
                || start.checked_add(bytes).is_none_or(|end| end > len)
            {
                return Err(invalid("embedded descriptor lies outside the extent"));
            }
            let mut text = vec![0; bytes as usize];
            s.dev.read_at(start, &mut text)?;
            Some(text)
        };
        Ok((s, text))
    }

    /// Walk the markers of a compressed stream from `overhead` sectors on.
    fn scan(&mut self, overhead: u64) -> Result<Vec<(u64, u64)>> {
        let grain_sectors = self.grain / SECTOR;
        let mut found = Vec::new();
        let mut pos = overhead
            .checked_mul(SECTOR)
            .filter(|&p| p != 0 && p < self.dev_len)
            .unwrap_or(SECTOR);
        let mut m = [0u8; 16];
        while pos
            .checked_add(SECTOR)
            .is_some_and(|end| end <= self.dev_len)
        {
            self.dev.read_at(pos, &mut m)?;
            let value = le64(&m, 0);
            let size = u64::from(le32(&m, 8));
            let span = if size != 0 {
                let span = (12 + size).div_ceil(SECTOR) * SECTOR;
                if pos.checked_add(span).is_none_or(|end| end > self.dev_len) {
                    break;
                }
                if value.is_multiple_of(grain_sectors) && value < self.capacity / SECTOR {
                    if found.len() == MAX_SCANNED_GRAINS {
                        return Err(Error::Unsupported(
                            "VMDK: stream without a grain directory has too many grains to index"
                                .into(),
                        ));
                    }
                    found.push((value, pos));
                }
                span
            } else {
                match le32(&m, 12) {
                    // Grain table, grain directory, footer: `value` sectors
                    // of metadata follow the marker.
                    1..=MARKER_FOOTER => {
                        let Some(span) = value.checked_add(1).and_then(|n| n.checked_mul(SECTOR))
                        else {
                            break;
                        };
                        span
                    }
                    _ => break,
                }
            };
            pos = match pos.checked_add(span) {
                Some(pos) => pos,
                None => break,
            };
        }
        // A grain written twice: the later copy wins.
        found.sort_by_key(|&(lba, _)| lba);
        found.reverse();
        found.dedup_by_key(|&mut (lba, _)| lba);
        found.reverse();
        Ok(found)
    }

    fn open_cowd(mut dev: Box<dyn BlockDevice>) -> Result<Self> {
        let mut h = [0u8; 32];
        dev.read_at(0, &mut h)?;
        let version = le32(&h, 4);
        if version != 1 {
            return Err(Error::Unsupported(format!("VMDK: COWD version {version}")));
        }
        let mut s = Self::new(
            dev,
            u64::from(le32(&h, 12)),
            u64::from(le32(&h, 16)),
            COWD_TABLE_ENTRIES,
            4,
            Form::Cowd,
        )?;
        // Grains past a short directory are simply not in this extent.
        let entries = s.directory_entries().min(u64::from(le32(&h, 24)));
        let dir = s
            .directory(u64::from(le32(&h, 20)), entries)
            .ok_or_else(|| invalid("COWD grain directory lies outside the extent"))?;
        s.dirs.push(dir);
        Ok(s)
    }

    fn open_se(mut dev: Box<dyn BlockDevice>) -> Result<Self> {
        let len = dev.total_size();
        let mut h = [0u8; 512];
        dev.read_at(0, &mut h)?;
        let version = le64(&h, 8);
        if version != SE_VERSION {
            return Err(Error::Unsupported(format!(
                "VMDK: seSparse version {version:#x}"
            )));
        }
        let field = |i: usize| le64(&h, i * 8);
        let volatile = sectors(field(10))?;
        let mut v = [0u8; 32];
        if volatile == 0 || volatile.checked_add(SECTOR).is_none_or(|end| end > len) {
            return Err(invalid("seSparse volatile header lies outside the extent"));
        }
        dev.read_at(volatile, &mut v)?;
        if le64(&v, 0) != SE_VOLATILE_MAGIC {
            return Err(invalid("seSparse volatile header magic"));
        }
        if le64(&v, 24) != 0 {
            return Err(Error::Unsupported(
                "VMDK: seSparse extent has a journal to replay (not closed cleanly)".into(),
            ));
        }
        let table_entries = field(4)
            .checked_mul(SECTOR / 8)
            .ok_or_else(|| invalid("seSparse grain table size"))?;
        let mut s = Self::new(
            dev,
            field(2),
            field(3),
            table_entries,
            8,
            Form::Se {
                tables: sectors(field(18))?,
                grains: sectors(field(24))?,
            },
        )?;
        let held = field(17).saturating_mul(SECTOR / 8);
        let entries = s.directory_entries().min(held);
        let dir = s
            .directory(field(16), entries)
            .ok_or_else(|| invalid("seSparse grain directory lies outside the extent"))?;
        s.dirs.push(dir);
        Ok(s)
    }

    fn entry(&self, bytes: &[u8]) -> u64 {
        if self.entry_size == 8 {
            le64(bytes, 0)
        } else {
            u64::from(le32(bytes, 0))
        }
    }

    /// Where `grain` lives according to directory `which`.
    fn locate(&mut self, which: usize, grain: u64) -> Result<Grain> {
        if let Form::Scanned(index) = &self.form {
            let lba = grain * (self.grain / SECTOR);
            return Ok(match index.binary_search_by_key(&lba, |&(lba, _)| lba) {
                Ok(i) => index.get(i).map_or(Grain::Hole, |&(_, at)| Grain::At(at)),
                Err(_) => Grain::Hole,
            });
        }
        let dir = *self
            .dirs
            .get(which)
            .ok_or_else(|| invalid("no grain directory"))?;
        let table_index = grain / self.entries_per_table;
        if table_index >= dir.entries {
            return Ok(Grain::Hole);
        }
        let table_bytes = self.entries_per_table as usize * self.entry_size;
        if !matches!(self.cached, Some((w, i, _)) if w == which && i == table_index) {
            self.cached = None;
            let mut e = [0u8; 8];
            let e = e.get_mut(..self.entry_size).unwrap_or_default();
            self.dev
                .read_at(dir.offset + table_index * self.entry_size as u64, e)?;
            let raw = self.entry(e);
            let start = match self.form {
                _ if raw == 0 => None,
                Form::Se { tables, .. } => {
                    if raw >> 32 != 0x1000_0000 {
                        return Err(invalid("seSparse grain directory entry"));
                    }
                    (raw & 0xffff_ffff)
                        .checked_mul(table_bytes as u64)
                        .and_then(|o| o.checked_add(tables))
                }
                _ => raw.checked_mul(SECTOR),
            };
            if let Some(start) = start {
                if start
                    .checked_add(table_bytes as u64)
                    .is_none_or(|end| end > self.dev_len)
                {
                    return Err(invalid("grain table lies outside the extent"));
                }
                self.table.resize(table_bytes, 0);
                self.dev.read_at(start, &mut self.table)?;
            } else if raw != 0 {
                return Err(invalid("grain table offset overflows"));
            }
            self.cached = Some((which, table_index, start.is_some()));
        }
        if !matches!(self.cached, Some((_, _, true))) {
            return Ok(Grain::Hole);
        }
        let slot = (grain % self.entries_per_table) as usize * self.entry_size;
        let raw = self.entry(self.table.get(slot..).unwrap_or_default());
        let at = match self.form {
            Form::Hosted { zero_grain } => match raw {
                0 => return Ok(Grain::Hole),
                1 if zero_grain => return Ok(Grain::Zero),
                _ => raw.checked_mul(SECTOR),
            },
            Form::Se { grains, .. } => match raw >> 60 {
                0 if raw == 0 => return Ok(Grain::Hole),
                // 1: unmapped by the guest, which reads as zeros.
                1 | 2 => return Ok(Grain::Zero),
                3 => {
                    let index = ((raw >> 48) & 0xfff) | ((raw & 0xffff_ffff_ffff) << 12);
                    index
                        .checked_mul(self.grain)
                        .and_then(|o| o.checked_add(grains))
                }
                _ => return Err(invalid("seSparse grain table entry")),
            },
            _ => match raw {
                0 => return Ok(Grain::Hole),
                _ => raw.checked_mul(SECTOR),
            },
        };
        let need = if self.compressed {
            12
        } else {
            self.grain.min(self.capacity - grain * self.grain)
        };
        match at {
            Some(at) if at.checked_add(need).is_some_and(|end| end <= self.dev_len) => {
                Ok(Grain::At(at))
            }
            _ => Err(invalid("grain lies outside the extent")),
        }
    }

    /// Decompress the grain whose marker or data starts at `at`.
    fn inflate(&mut self, grain: u64, at: u64) -> Result<()> {
        if self.inflated == Some(grain) {
            return Ok(());
        }
        self.inflated = None;
        if cfg!(not(feature = "gzip")) {
            return Err(Error::Unsupported(
                "VMDK: compressed (streamOptimized) grains need the `gzip` feature".into(),
            ));
        }
        let limit = self.grain * 2 + 4096;
        let (start, size) = if self.markers {
            let mut m = [0u8; 12];
            self.dev.read_at(at, &mut m)?;
            if le64(&m, 0) != grain * (self.grain / SECTOR) {
                return Err(invalid("compressed grain marker names another sector"));
            }
            (at + 12, u64::from(le32(&m, 8)))
        } else {
            (at, (self.dev_len - at).min(limit))
        };
        if size == 0 || size > limit || start.checked_add(size).is_none_or(|end| end > self.dev_len)
        {
            return Err(invalid("compressed grain size"));
        }
        self.packed.resize(size as usize, 0);
        self.dev.read_at(start, &mut self.packed)?;
        self.data.resize(self.grain as usize, 0);
        let n = crate::compression::decompress_into(
            crate::compression::Algo::Zlib,
            &self.packed,
            &mut self.data,
        )?;
        if (n as u64) < self.grain.min(self.capacity - grain * self.grain) {
            return Err(invalid("compressed grain is short"));
        }
        if let Some(tail) = self.data.get_mut(n..) {
            tail.fill(0);
        }
        self.inflated = Some(grain);
        Ok(())
    }

    fn fetch(&mut self, which: usize, grain: u64, within: u64, out: &mut [u8]) -> Result<bool> {
        match self.locate(which, grain)? {
            Grain::Hole => return Ok(false),
            Grain::Zero => out.fill(0),
            Grain::At(at) if self.compressed => {
                self.inflate(grain, at)?;
                let from = self
                    .data
                    .get(within as usize..)
                    .and_then(|d| d.get(..out.len()))
                    .ok_or_else(|| invalid("read crosses a grain"))?;
                out.copy_from_slice(from);
            }
            Grain::At(at) => self.dev.read_at(at + within, out)?,
        }
        Ok(true)
    }

    /// Read part of one grain: `out` starts `within` bytes into `grain`
    /// and must not cross its end. `false` means the extent does not hold
    /// the grain and `out` is untouched. When the primary metadata is
    /// damaged the redundant directory answers instead.
    pub fn read_grain(&mut self, grain: u64, within: u64, out: &mut [u8]) -> Result<bool> {
        if grain
            .checked_mul(self.grain)
            .is_none_or(|start| start >= self.capacity)
        {
            return Ok(false);
        }
        let first = match self.fetch(0, grain, within, out) {
            Ok(held) => return Ok(held),
            Err(e) => e,
        };
        for which in 1..self.dirs.len() {
            if let Ok(held) = self.fetch(which, grain, within, out) {
                return Ok(held);
            }
        }
        Err(first)
    }
}
