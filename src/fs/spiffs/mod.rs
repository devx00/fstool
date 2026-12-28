//! Read SPIFFS (SPI Flash File System) images.
//!
//! SPIFFS divides the flash into logical blocks and each block into logical
//! pages. The first page(s) of a block hold its *object lookup table*: one
//! object id per remaining page of the block (all-ones = free, zero =
//! deleted, top bit set = object index page). The last two id-sized slots
//! of the lookup area hold the optional magic and the erase count.
//!
//! ```text
//! page header      obj_id | span_ix | flags                       (packed)
//! index header     page header | pad to 4 | size u32 | type u8 | name | meta
//!                  [| pad to page_ix width] | page_ix[]           (span_ix 0)
//! index page       page header | pad to 4 | page_ix[]             (span_ix > 0)
//! data page        page header | data
//! ```
//!
//! Flags are active-low: bit 0 used, bit 1 finalized, bit 2 index page,
//! bit 6 index header being deleted, bit 7 deleted.
//!
//! Nothing in the image records the build configuration (page and block
//! size, integer widths, byte order, name and metadata length, alignment),
//! so [`Spiffs::open`] searches the common configurations and keeps the one
//! under which the lookup tables, the page headers they describe, the magic
//! and the object index tables agree. [`Options`] pins any of them.
//!
//! The namespace is flat; names are presented as paths, so an object named
//! `/www/index.html` appears as `index.html` inside directory `www`. When
//! several objects normalise to the same path the lowest object id is
//! shown, and an object whose name is also a directory prefix of another is
//! hidden by the directory; [`Spiffs::objects`] always lists everything.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Spiffs, "spiffs");

const MAGIC_BASE: u32 = 0x2014_0529;

const FLAG_USED: u8 = 1 << 0;
const FLAG_FINAL: u8 = 1 << 1;
const FLAG_INDEX: u8 = 1 << 2;
const FLAG_IXDELE: u8 = 1 << 6;
const FLAG_DELET: u8 = 1 << 7;
/// Flag bits SPIFFS never clears.
const FLAG_RESERVED: u8 = 0x38;

const TYPE_DIR: u8 = 2;
const TYPE_SOFT_LINK: u8 = 4;
/// Size of an object whose length was never committed.
const UNDEFINED_LEN: u32 = u32::MAX;

const MAX_PAGE_SIZE: usize = 1 << 16;
const MAX_BLOCK_SIZE: usize = 1 << 24;
/// Upper bound on logical pages; bounds the in-memory lookup table.
const MAX_PAGES: u64 = 1 << 24;
const MAX_SYMLINK: u64 = 4096;
/// Default `SPIFFS_OBJ_NAME_LEN`.
const DEFAULT_NAME_LEN: usize = 32;

/// Page sizes tried by auto-detection, most common first.
const PAGE_SIZES: [usize; 7] = [256, 512, 128, 1024, 2048, 4096, 64];
/// Block sizes tried by auto-detection, most common first.
const BLOCK_SIZES: [usize; 10] = [
    4096, 8192, 16384, 32768, 65536, 2048, 1024, 512, 131_072, 262_144,
];
const WIDTHS: [usize; 3] = [2, 4, 1];

/// Size of the leading detection sample.
const SAMPLE_HEAD: u64 = 256 * 1024;
/// Size of each further detection sample.
const SAMPLE_CHUNK: u64 = 128 * 1024;
/// Devices up to this size are sampled whole when the cheap sample fails.
const SAMPLE_WHOLE: u64 = 32 * 1024 * 1024;
/// Object index headers examined to find the index table layout.
const LAYOUT_SAMPLES: usize = 64;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("spiffs: {reason}"))
}

/// Width of one of the configurable SPIFFS integer types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntWidth {
    U8,
    U16,
    U32,
}

impl IntWidth {
    /// Size in bytes.
    pub const fn bytes(self) -> usize {
        match self {
            IntWidth::U8 => 1,
            IntWidth::U16 => 2,
            IntWidth::U32 => 4,
        }
    }

    fn from_bytes(n: usize) -> Self {
        match n {
            1 => IntWidth::U8,
            2 => IntWidth::U16,
            _ => IntWidth::U32,
        }
    }
}

/// Build-time configuration of the SPIFFS that wrote an image. Every field
/// left `None` is auto-detected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Logical page size in bytes.
    pub page_size: Option<u32>,
    /// Logical block size in bytes.
    pub block_size: Option<u32>,
    /// `SPIFFS_OBJ_NAME_LEN`, terminator included.
    pub obj_name_len: Option<u32>,
    /// `SPIFFS_OBJ_META_LEN`.
    pub meta_len: Option<u32>,
    /// `SPIFFS_USE_MAGIC`.
    pub use_magic: Option<bool>,
    /// `SPIFFS_USE_MAGIC_LENGTH`.
    pub use_magic_length: Option<bool>,
    /// `SPIFFS_ALIGNED_OBJECT_INDEX_TABLES`.
    pub aligned_object_index_tables: Option<bool>,
    /// Width of `spiffs_obj_id`.
    pub obj_id_width: Option<IntWidth>,
    /// Width of `spiffs_page_ix`.
    pub page_ix_width: Option<IntWidth>,
    /// Width of `spiffs_span_ix`.
    pub span_ix_width: Option<IntWidth>,
    /// Width of `spiffs_block_ix`. Block indices are never stored on flash,
    /// so this does not change how an image is read.
    pub block_ix_width: Option<IntWidth>,
    /// Byte order of the target that wrote the image.
    pub big_endian: Option<bool>,
}

/// The configuration an image was opened with (given or detected).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub page_size: u32,
    pub block_size: u32,
    pub obj_name_len: u32,
    pub meta_len: u32,
    pub use_magic: bool,
    pub use_magic_length: bool,
    pub aligned_object_index_tables: bool,
    pub obj_id_width: IntWidth,
    pub page_ix_width: IntWidth,
    pub span_ix_width: IntWidth,
    pub block_ix_width: IntWidth,
    pub big_endian: bool,
}

/// One stored object, as found on flash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectInfo {
    /// Object id (without the index flag).
    pub id: u32,
    /// Raw name bytes up to the terminator.
    pub name: Vec<u8>,
    pub size: u64,
    /// `spiffs_obj_type`: 1 file, 2 directory, 3 hard link, 4 soft link.
    pub obj_type: u8,
    /// Raw `SPIFFS_OBJ_META_LEN` bytes.
    pub meta: Vec<u8>,
}

fn free_value(width: usize) -> u32 {
    if width >= 4 {
        u32::MAX
    } else {
        (1u32 << (8 * width)) - 1
    }
}

fn index_flag(width: usize) -> u32 {
    1u32 << (8 * width.clamp(1, 4) - 1)
}

/// Read a `width`-byte integer; `None` when it lies outside `buf`.
fn get(buf: &[u8], off: usize, width: usize, be: bool) -> Option<u32> {
    let bytes = buf.get(off..off.checked_add(width)?)?;
    let fold = |acc: u32, b: &u8| (acc << 8) | u32::from(*b);
    Some(if be {
        bytes.iter().fold(0, fold)
    } else {
        bytes.iter().rev().fold(0, fold)
    })
}

/// The part of the configuration that locates lookup tables and pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Geom {
    ps: usize,
    bs: usize,
    idw: usize,
    spanw: usize,
    be: bool,
}

impl Geom {
    fn valid(&self) -> bool {
        self.ps <= MAX_PAGE_SIZE
            && self.bs <= MAX_BLOCK_SIZE
            && self.ps >= self.name_off() + 2
            && self.bs.is_multiple_of(self.ps)
            && self.bs / self.ps >= 2
            && self.entries() >= 1
    }
    fn pages_per_block(&self) -> usize {
        self.bs / self.ps
    }
    fn lookup_pages(&self) -> usize {
        (self.pages_per_block() * self.idw / self.ps).max(1)
    }
    /// Lookup entries (= non-lookup pages) per block.
    fn entries(&self) -> usize {
        let lp = self.lookup_pages();
        self.pages_per_block()
            .saturating_sub(lp)
            .min(lp * self.ps / self.idw)
    }
    fn magic_slot(&self) -> usize {
        self.lookup_pages() * self.ps - 2 * self.idw
    }
    fn magic(&self) -> u32 {
        (MAGIC_BASE ^ self.ps as u32) & free_value(self.idw)
    }
    fn magic_with_length(&self, block_count: u64, block: u64) -> u32 {
        (MAGIC_BASE ^ self.ps as u32 ^ block_count.wrapping_sub(block) as u32)
            & free_value(self.idw)
    }
    /// Size of the packed page header.
    fn hdr_len(&self) -> usize {
        self.idw + self.spanw + 1
    }
    /// Page header padded to four bytes: where index pages keep their data.
    fn ix_base(&self) -> usize {
        self.hdr_len().next_multiple_of(4)
    }
    /// Offset of the name in an object index header.
    fn name_off(&self) -> usize {
        self.ix_base() + 5
    }
    fn data_per_page(&self) -> usize {
        self.ps - self.hdr_len()
    }
}

/// Parts of the device read for auto-detection.
struct Sample {
    total: u64,
    regions: Vec<(u64, Vec<u8>)>,
}

impl Sample {
    fn read(dev: &mut dyn BlockDevice, wide: bool) -> Result<Self> {
        let total = dev.total_size();
        let mut spans: Vec<(u64, u64)> = Vec::new();
        if wide && total <= SAMPLE_WHOLE {
            spans.push((0, total));
        } else {
            spans.push((0, total.min(SAMPLE_HEAD)));
            let (chunk, count) = if wide {
                (SAMPLE_HEAD, 64)
            } else {
                (SAMPLE_CHUNK, 4)
            };
            for i in 1..=count {
                // Evenly spread, the last one ending at the device end.
                let off = (total / count).saturating_mul(i).saturating_sub(chunk) / chunk * chunk;
                let end = spans.last().map_or(0, |s| s.0 + s.1);
                if off >= end && off < total {
                    spans.push((off, (total - off).min(chunk)));
                }
            }
        }
        let mut regions = Vec::with_capacity(spans.len());
        for (off, len) in spans {
            let mut data = vec![0; len as usize];
            dev.read_at(off, &mut data)?;
            regions.push((off, data));
        }
        Ok(Self { total, regions })
    }

    fn covers_device(&self) -> bool {
        self.regions.len() == 1 && self.regions[0].1.len() as u64 == self.total
    }

    /// Every whole block of size `bs` inside the sample: `(index, bytes)`.
    fn blocks(&self, bs: usize) -> impl Iterator<Item = (u64, &[u8])> {
        let count = self.total / bs as u64;
        self.regions.iter().flat_map(move |(off, data)| {
            let first = off.div_ceil(bs as u64);
            (first..count).map_while(move |b| {
                let start = usize::try_from(b * bs as u64 - off).ok()?;
                Some((b, data.get(start..start.checked_add(bs)?)?))
            })
        })
    }
}

/// Evidence for one candidate geometry.
#[derive(Clone, Copy, Debug, Default)]
struct Score {
    /// Lookup entries whose page header agrees.
    good: u32,
    /// Lookup entries whose page header disagrees.
    bad: u32,
    /// Plausible object index headers among `good`.
    headers: u32,
    magic: u32,
    magic_len: u32,
    /// Blocks that are not entirely erased.
    nonblank: u32,
}

impl Score {
    fn magics(&self) -> u32 {
        self.magic + self.magic_len
    }

    fn accepted(&self, g: &Geom) -> bool {
        if u64::from(self.bad) * 16 > u64::from(self.good) {
            return false;
        }
        if self.good >= 1 && self.headers >= 1 {
            return true;
        }
        // An empty but formatted file system: every block carries the magic.
        let need = if g.idw == 1 { 8 } else { 2 };
        self.bad == 0 && self.magics() >= need && self.magics() == self.nonblank
    }

    fn rank(&self) -> (bool, u32, u32, u32) {
        (self.bad == 0, self.magics(), self.good, u32::MAX - self.bad)
    }
}

fn evaluate(g: &Geom, sample: &Sample, blank: &[bool]) -> Score {
    let mut s = Score::default();
    let (lp, n) = (g.lookup_pages(), g.entries());
    let (free, flag) = (free_value(g.idw), index_flag(g.idw));
    let block_count = sample.total / g.bs as u64;
    let slot = g.magic_slot();
    for ((b, blk), blank) in sample.blocks(g.bs).zip(blank) {
        if *blank {
            continue;
        }
        s.nonblank += 1;
        let magic = get(blk, slot, g.idw, g.be);
        let has_magic = if magic == Some(g.magic()) {
            s.magic += 1;
            true
        } else if magic == Some(g.magic_with_length(block_count, b)) {
            s.magic_len += 1;
            true
        } else {
            false
        };
        for i in 0..n {
            let off = i * g.idw;
            if has_magic && off == slot {
                continue;
            }
            let Some(v) = get(blk, off, g.idw, g.be) else {
                break;
            };
            if v == 0 {
                continue;
            }
            let Some(page) = blk.get((lp + i) * g.ps..(lp + i + 1) * g.ps) else {
                break;
            };
            let id = get(page, 0, g.idw, g.be);
            if v == free {
                if id != Some(free) {
                    s.bad += 1;
                }
                continue;
            }
            let flags = page.get(g.idw + g.spanw).copied().unwrap_or(0);
            let is_index = v & flag != 0;
            let ok = id == Some(v)
                && flags & FLAG_USED == 0
                && flags & FLAG_RESERVED == FLAG_RESERVED
                && (flags & FLAG_INDEX == 0) == is_index;
            if !ok {
                s.bad += 1;
                if s.bad >= 32 && s.bad > s.good {
                    return s;
                }
                continue;
            }
            s.good += 1;
            if is_index && get(page, g.idw, g.spanw, g.be) == Some(0) {
                let ty = page.get(g.ix_base() + 4).copied().unwrap_or(0);
                let first = page.get(g.name_off()).copied().unwrap_or(0);
                if (1..=4).contains(&ty) && first != 0 && first != 0xff {
                    s.headers += 1;
                }
            }
        }
    }
    s
}

fn candidates<T: Copy>(given: Option<T>, defaults: &[T]) -> Vec<T> {
    given.map_or_else(|| defaults.to_vec(), |v| vec![v])
}

/// Find the geometry the sample is most consistent with. A geometry fully
/// pinned by `opts` is returned without requiring evidence.
fn detect(sample: &Sample, opts: &Options) -> Option<(Geom, Score)> {
    let pss = candidates(opts.page_size.map(|v| v as usize), &PAGE_SIZES);
    let bss = candidates(opts.block_size.map(|v| v as usize), &BLOCK_SIZES);
    let idws = candidates(opts.obj_id_width.map(IntWidth::bytes), &WIDTHS);
    let spanws = candidates(opts.span_ix_width.map(IntWidth::bytes), &WIDTHS);
    let bes = candidates(opts.big_endian, &[false, true]);
    let forced = pss.len() * bss.len() * idws.len() * spanws.len() * bes.len() == 1;
    let mut best: Option<(Geom, Score)> = None;
    for &bs in &bss {
        if bs == 0 || bs > MAX_BLOCK_SIZE {
            continue;
        }
        let blank: Vec<bool> = sample
            .blocks(bs)
            .map(|(_, blk)| blk.iter().all(|&b| b == 0xff))
            .collect();
        if !forced && blank.iter().all(|&b| b) {
            continue;
        }
        for &ps in &pss {
            for &idw in &idws {
                for &spanw in &spanws {
                    for &be in &bes {
                        let g = Geom {
                            ps,
                            bs,
                            idw,
                            spanw,
                            be,
                        };
                        if ps == 0 || !g.valid() {
                            continue;
                        }
                        let s = evaluate(&g, sample, &blank);
                        if !forced && !s.accepted(&g) {
                            continue;
                        }
                        if best.as_ref().is_none_or(|(_, b)| s.rank() > b.rank()) {
                            best = Some((g, s));
                        }
                    }
                }
            }
        }
    }
    best
}

/// Split an index-table offset into name length, meta length and alignment,
/// honouring what `opts` pins and otherwise preferring common values.
fn derive(
    table: usize,
    name_off: usize,
    pixw: usize,
    opts: &Options,
) -> Option<(usize, usize, bool)> {
    let r = table.checked_sub(name_off)?;
    let fits = |name: usize, meta: usize, aligned: bool| {
        let len = name_off.saturating_add(name).saturating_add(meta);
        let len = if aligned {
            len.checked_next_multiple_of(pixw)
        } else {
            Some(len)
        };
        name >= 1 && len == Some(table)
    };
    let name_opt = opts.obj_name_len.map(|v| v as usize);
    let meta_opt = opts.meta_len.map(|v| v as usize);
    let aligns = candidates(opts.aligned_object_index_tables, &[false, true]);
    let name = name_opt.unwrap_or(DEFAULT_NAME_LEN);
    let common = candidates(meta_opt, &[0, 4, 8]);
    for &aligned in &aligns {
        for &meta in &common {
            if fits(name, meta, aligned) {
                return Some((name, meta, aligned));
            }
        }
    }
    let packed = aligns.contains(&false);
    if packed && let Some(meta) = r.checked_sub(name) {
        let wanted = meta_opt.map_or(meta <= 16, |m| m == meta);
        if wanted && fits(name, meta, false) {
            return Some((name, meta, false));
        }
    }
    let meta = meta_opt.unwrap_or(0);
    if name_opt.is_none() {
        if packed && r > meta {
            return Some((r - meta, meta, false));
        }
        if aligns.contains(&true) {
            for pad in 1..pixw {
                if let Some(name) = r.checked_sub(meta.saturating_add(pad))
                    && fits(name, meta, true)
                {
                    return Some((name, meta, true));
                }
            }
        }
    }
    if meta_opt.is_none() && aligns.contains(&true) {
        for pad in 1..pixw {
            if let Some(meta) = r.checked_sub(name.saturating_add(pad))
                && fits(name, meta, true)
            {
                return Some((name, meta, true));
            }
        }
    }
    None
}

/// Everything needed to follow an object's index to its data.
#[derive(Clone, Copy, Debug)]
struct Layout {
    g: Geom,
    pixw: usize,
    /// Offset of the page index table in an object index header.
    hdr_tab: usize,
    name_len: usize,
    meta_len: usize,
    total_pages: u64,
}

impl Layout {
    /// Data pages addressed by the index header.
    fn hdr_cap(&self) -> u64 {
        ((self.g.ps - self.hdr_tab) / self.pixw) as u64
    }
    /// Data pages addressed by each further index page.
    fn ix_cap(&self) -> u64 {
        ((self.g.ps - self.g.ix_base()) / self.pixw) as u64
    }
}

struct Object {
    id: u32,
    name: Vec<u8>,
    size: u64,
    ty: u8,
    meta: Vec<u8>,
    mtime: u32,
    hdr_pix: u32,
    /// `(span_ix, page)` of the index pages after the header, sorted.
    ix: Vec<(u32, u32)>,
}

enum Kind {
    Dir(BTreeMap<String, usize>),
    Obj(usize),
}

struct Node {
    parent: usize,
    kind: Kind,
}

/// A resolved path.
pub struct Entry {
    pub attrs: FileAttrs,
    node: usize,
}

/// An opened SPIFFS image.
pub struct Spiffs {
    config: Config,
    layout: Layout,
    objects: Vec<Object>,
    nodes: Vec<Node>,
    block_count: u64,
    free_pages: u64,
}

/// Whether the device looks like a SPIFFS image under one of the common
/// configurations. Heuristic: SPIFFS has no superblock, so this checks that
/// sampled object lookup tables agree with the page headers they describe
/// (or, for an empty file system, that every sampled block carries the
/// magic).
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let sample = Sample::read(dev, false)?;
    Ok(detect(&sample, &Options::default()).is_some())
}

/// Open a SPIFFS image, auto-detecting its configuration.
pub fn open(dev: &mut dyn BlockDevice) -> Result<Spiffs> {
    Spiffs::open(dev)
}

/// An index page found through the lookup tables.
struct IxPage {
    span: u32,
    pix: u32,
    flags: u8,
}

/// Lookup tables of the whole device.
struct Scan {
    /// Lookup entry of every page (zero for lookup pages themselves).
    lut: Vec<u32>,
    /// Valid index pages by object id (flag stripped).
    ix: BTreeMap<u32, Vec<IxPage>>,
    free_pages: u64,
}

fn scan(dev: &mut dyn BlockDevice, g: &Geom, block_count: u64, use_magic: bool) -> Result<Scan> {
    let (lp, n, ppb) = (g.lookup_pages(), g.entries(), g.pages_per_block());
    let (free, flag) = (free_value(g.idw), index_flag(g.idw));
    let total_pages = block_count * ppb as u64;
    let mut out = Scan {
        lut: vec![0; total_pages as usize],
        ix: BTreeMap::new(),
        free_pages: 0,
    };
    let mut table = vec![0; lp * g.ps];
    let mut hdr = [0u8; 9];
    let hdr = &mut hdr[..g.hdr_len()];
    for b in 0..block_count {
        dev.read_at(b * g.bs as u64, &mut table)?;
        for i in 0..n {
            let off = i * g.idw;
            if use_magic && off >= g.magic_slot() {
                break;
            }
            let Some(v) = get(&table, off, g.idw, g.be) else {
                break;
            };
            let pix = b * ppb as u64 + (lp + i) as u64;
            if let Some(slot) = out.lut.get_mut(pix as usize) {
                *slot = v;
            }
            if v == free {
                out.free_pages += 1;
            } else if v != 0 && v & flag != 0 {
                dev.read_at(pix * g.ps as u64, hdr)?;
                let flags = hdr[g.idw + g.spanw];
                let live = flags & (FLAG_USED | FLAG_FINAL | FLAG_INDEX) == 0
                    && flags & FLAG_DELET != 0
                    && get(hdr, 0, g.idw, g.be) == Some(v);
                if let (true, Some(span)) = (live, get(hdr, g.idw, g.spanw, g.be)) {
                    out.ix.entry(v & !flag).or_default().push(IxPage {
                        span,
                        pix: pix as u32,
                        flags,
                    });
                }
            }
        }
    }
    Ok(out)
}

/// How many of the first `count` table entries of an index page point at
/// live data pages of object `id`.
fn live_refs(
    page: &[u8],
    table: usize,
    pixw: usize,
    be: bool,
    count: u64,
    id: u32,
    lut: &[u32],
) -> u64 {
    (0..count)
        .map_while(|k| {
            get(
                page,
                table.checked_add((k as usize).checked_mul(pixw)?)?,
                pixw,
                be,
            )
        })
        .filter(|&e| lut.get(e as usize) == Some(&id))
        .count() as u64
}

impl Spiffs {
    /// Open a SPIFFS image, auto-detecting its configuration.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open a SPIFFS image; fields of `opts` left `None` are auto-detected.
    pub fn open_with(dev: &mut dyn BlockDevice, opts: Options) -> Result<Self> {
        let sample = Sample::read(dev, false)?;
        let found = match detect(&sample, &opts) {
            Some(found) => Some(found),
            None if sample.covers_device() => None,
            None => detect(&Sample::read(dev, true)?, &opts),
        };
        let (g, score) = found.ok_or_else(|| {
            invalid("no consistent layout found; the configuration may need to be given")
        })?;
        let block_count = dev.total_size() / g.bs as u64;
        let total_pages = block_count * g.pages_per_block() as u64;
        if block_count == 0 {
            return Err(invalid("device smaller than one block"));
        }
        if total_pages > MAX_PAGES {
            return Err(invalid("too many pages"));
        }
        let saw_magic =
            score.magics() > 0 && u64::from(score.magics()) * 2 >= u64::from(score.nonblank);
        let use_magic = opts.use_magic.unwrap_or(saw_magic);
        let use_magic_length = opts
            .use_magic_length
            .unwrap_or(use_magic && score.magic_len > score.magic);

        let scanned = scan(dev, &g, block_count, use_magic)?;
        let (pixw, hdr_tab, name_len, meta_len, aligned) =
            detect_layout(dev, &g, &scanned, total_pages, &opts)?;
        let layout = Layout {
            g,
            pixw,
            hdr_tab,
            name_len,
            meta_len,
            total_pages,
        };
        if hdr_tab.checked_add(pixw).is_none_or(|end| end > g.ps) || layout.ix_cap() == 0 {
            return Err(invalid("object index header does not fit in a page"));
        }
        let objects = load_objects(dev, &layout, &scanned)?;
        let nodes = build_tree(&objects);
        Ok(Self {
            config: Config {
                page_size: g.ps as u32,
                block_size: g.bs as u32,
                obj_name_len: name_len as u32,
                meta_len: meta_len as u32,
                use_magic,
                use_magic_length,
                aligned_object_index_tables: aligned,
                obj_id_width: IntWidth::from_bytes(g.idw),
                page_ix_width: IntWidth::from_bytes(pixw),
                span_ix_width: IntWidth::from_bytes(g.spanw),
                block_ix_width: opts.block_ix_width.unwrap_or(IntWidth::from_bytes(pixw)),
                big_endian: g.be,
            },
            layout,
            objects,
            nodes,
            block_count,
            free_pages: scanned.free_pages,
        })
    }

    /// The configuration the image was opened with.
    pub fn config(&self) -> Config {
        self.config
    }

    /// Every live object, by ascending id, with its raw name.
    pub fn objects(&self) -> Vec<ObjectInfo> {
        self.objects
            .iter()
            .map(|o| ObjectInfo {
                id: o.id,
                name: o.name.clone(),
                size: o.size,
                obj_type: o.ty,
                meta: o.meta.clone(),
            })
            .collect()
    }

    fn stats(&self) -> crate::fs::StatFs {
        crate::fs::StatFs {
            block_size: self.layout.g.ps as u32,
            blocks: self.block_count * self.layout.g.entries() as u64,
            blocks_free: self.free_pages,
            blocks_avail: self.free_pages,
            inodes: self.objects.len() as u64,
            inodes_free: 0,
            name_max: self.layout.name_len.saturating_sub(1) as u32,
        }
    }

    fn attrs(&self, node: usize) -> Option<FileAttrs> {
        let (kind, mode, size, nlink, mtime, inode) = match &self.nodes.get(node)?.kind {
            Kind::Dir(children) => {
                let subdirs = children
                    .values()
                    .filter(|c| matches!(self.nodes.get(**c), Some(n) if matches!(n.kind, Kind::Dir(_))))
                    .count();
                (
                    EntryKind::Dir,
                    0o755,
                    0,
                    2 + subdirs as u32,
                    0,
                    0x8000_0000 | node as u32,
                )
            }
            Kind::Obj(i) => {
                let o = self.objects.get(*i)?;
                let (kind, mode) = if o.ty == TYPE_SOFT_LINK {
                    (EntryKind::Symlink, 0o777)
                } else {
                    (EntryKind::Regular, 0o644)
                };
                (kind, mode, o.size, 1, o.mtime, o.id)
            }
        };
        let page = self.layout.g.ps as u64;
        Some(FileAttrs {
            kind,
            mode,
            uid: 0,
            gid: 0,
            size,
            blocks: size.div_ceil(self.layout.g.data_per_page() as u64) * page / 512,
            nlink,
            atime: mtime,
            mtime,
            ctime: mtime,
            rdev: 0,
            inode,
        })
    }

    /// Resolve a path; `.` and `..` components are honoured.
    fn lookup(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Entry> {
        let missing = || Error::InvalidArgument(format!("spiffs: missing {path:?}"));
        let mut node = 0;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let n = self.nodes.get(node).ok_or_else(missing)?;
            let Kind::Dir(children) = &n.kind else {
                return Err(missing());
            };
            node = if part == ".." {
                n.parent
            } else {
                *children.get(part).ok_or_else(missing)?
            };
        }
        let attrs = self.attrs(node).ok_or_else(missing)?;
        Ok(Entry { attrs, node })
    }

    /// List the children of a directory.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let entry = self.lookup(dev, path)?;
        let Some(Kind::Dir(children)) = self.nodes.get(entry.node).map(|n| &n.kind) else {
            return Err(Error::InvalidArgument("spiffs: not a directory".into()));
        };
        Ok(children
            .iter()
            .filter_map(|(name, &node)| {
                let a = self.attrs(node)?;
                Some(DirEntry {
                    name: name.clone(),
                    inode: a.inode,
                    kind: a.kind,
                    size: if a.kind == EntryKind::Regular {
                        a.size
                    } else {
                        0
                    },
                })
            })
            .collect())
    }

    fn object_at(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<&Object> {
        let entry = self.lookup(dev, path)?;
        match self.nodes.get(entry.node).map(|n| &n.kind) {
            Some(Kind::Obj(i)) => self.objects.get(*i),
            _ => None,
        }
        .ok_or_else(|| Error::InvalidArgument("spiffs: not a file".into()))
    }

    fn reader<'a>(&self, dev: &'a mut dyn BlockDevice, o: &Object) -> FileReader<'a> {
        FileReader {
            dev,
            layout: self.layout,
            id: o.id,
            hdr_pix: o.hdr_pix,
            ix: o.ix.clone(),
            len: o.size,
            pos: 0,
            cached: None,
            table: Vec::new(),
            verified: None,
        }
    }

    /// Open a streaming, seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let o = self.object_at(dev, path)?;
        if o.ty == TYPE_SOFT_LINK {
            return Err(Error::InvalidArgument(
                "spiffs: expected a regular file".into(),
            ));
        }
        Ok(self.reader(dev, o))
    }

    /// Open an object by id, whether or not the path tree shows it.
    pub fn open_object_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        id: u32,
    ) -> Result<FileReader<'a>> {
        let i = self
            .objects
            .binary_search_by_key(&id, |o| o.id)
            .map_err(|_| Error::InvalidArgument(format!("spiffs: no object {id}")))?;
        Ok(self.reader(dev, &self.objects[i]))
    }

    /// Read the target of a soft-link object (`SPIFFS_TYPE_SOFT_LINK`).
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let o = self.object_at(dev, path)?;
        if o.ty != TYPE_SOFT_LINK {
            return Err(Error::InvalidArgument(
                "spiffs: expected a symbolic link".into(),
            ));
        }
        if o.size > MAX_SYMLINK {
            return Err(invalid("symbolic link too long"));
        }
        let mut buf = Vec::new();
        self.reader(dev, o).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Find the page index width and where the index table of an object index
/// header starts, by checking which reading makes the tables of real
/// headers point at their own data pages.
fn detect_layout(
    dev: &mut dyn BlockDevice,
    g: &Geom,
    scanned: &Scan,
    total_pages: u64,
    opts: &Options,
) -> Result<(usize, usize, usize, usize, bool)> {
    let pixws = candidates(opts.page_ix_width.map(IntWidth::bytes), &WIDTHS);
    let name_off = g.name_off();
    let dps = g.data_per_page() as u64;
    // (object id, header page, data pages implied by the size)
    let mut headers: Vec<(u32, Vec<u8>, u64)> = Vec::new();
    // Bytes past the last one any header has written.
    let mut written = name_off + 1;
    for (&id, pages) in &scanned.ix {
        if headers.len() >= LAYOUT_SAMPLES {
            break;
        }
        let Some(p) = pages
            .iter()
            .find(|p| p.span == 0 && p.flags & FLAG_IXDELE != 0)
        else {
            continue;
        };
        let mut page = vec![0; g.ps];
        dev.read_at(u64::from(p.pix) * g.ps as u64, &mut page)?;
        if let Some(last) = page.iter().rposition(|&b| b != 0xff) {
            written = written.max(last + 1);
        }
        let size = get(&page, g.ix_base(), 4, g.be).unwrap_or(UNDEFINED_LEN);
        let pages = if size == UNDEFINED_LEN {
            0
        } else {
            u64::from(size).div_ceil(dps)
        };
        headers.push((id, page, pages));
    }

    let mut best: Option<(u32, usize, usize)> = None;
    let mut spans: HashMap<u32, Option<u32>> = HashMap::new();
    for &pixw in &pixws {
        let last = (name_off + 1024).min(g.ps.saturating_sub(pixw));
        for table in name_off + 1..=last {
            if derive(table, name_off, pixw, opts).is_none() {
                continue;
            }
            let cap = ((g.ps - table) / pixw) as u64;
            let mut hits = 0;
            for (id, page, pages) in &headers {
                let want = (*pages).min(cap);
                if want == 0 || live_refs(page, table, pixw, g.be, want, *id, &scanned.lut) != want
                {
                    continue;
                }
                // The first entry must be the object's first data page.
                let Some(first) = get(page, table, pixw, g.be) else {
                    continue;
                };
                let span = match spans.get(&first) {
                    Some(span) => *span,
                    None => {
                        let mut hdr = [0u8; 9];
                        let hdr = &mut hdr[..g.hdr_len()];
                        let span = if u64::from(first) < total_pages {
                            dev.read_at(u64::from(first) * g.ps as u64, hdr)?;
                            get(hdr, g.idw, g.spanw, g.be)
                        } else {
                            None
                        };
                        spans.insert(first, span);
                        span
                    }
                };
                if span == Some(0) {
                    hits += 1;
                }
            }
            // Ties go to the wider page index, then the shorter header.
            let better = best.is_none_or(|(h, w, _)| hits > h || (hits == h && pixw > w));
            if hits > 0 && better {
                best = Some((hits, pixw, table));
            }
        }
    }
    if let Some((_, pixw, table)) = best
        && let Some((name, meta, aligned)) = derive(table, name_off, pixw, opts)
    {
        return Ok((pixw, table, name, meta, aligned));
    }

    // No object has data to learn from: fall back to the defaults, widened
    // to cover whatever the headers have written past the name.
    let pixw = opts.page_ix_width.map_or(g.idw, IntWidth::bytes);
    let extra = written.saturating_sub(name_off + DEFAULT_NAME_LEN);
    let (mut name, mut meta) = (DEFAULT_NAME_LEN, 0);
    if extra > 8 {
        name = written - name_off;
    } else if extra > 0 {
        meta = extra.next_multiple_of(4);
    }
    let name = opts.obj_name_len.map_or(name, |v| v as usize);
    let meta = opts.meta_len.map_or(meta, |v| v as usize);
    let aligned = opts.aligned_object_index_tables.unwrap_or(false);
    let len = name_off
        .checked_add(name)
        .and_then(|v| v.checked_add(meta))
        .ok_or_else(|| invalid("object index header does not fit in a page"))?;
    let table = if aligned {
        len.next_multiple_of(pixw)
    } else {
        len
    };
    Ok((pixw, table, name, meta, aligned))
}

/// ESP-IDF keeps the modification time in the first 4 (or, with
/// `CONFIG_SPIFFS_MTIME_WIDE_64_BITS`, 8) metadata bytes.
fn meta_mtime(meta: &[u8], be: bool) -> u32 {
    let word = |off| get(meta, off, 4, be);
    if let (Some(a), Some(b)) = (word(0), word(4)) {
        let (hi, lo) = if be { (a, b) } else { (b, a) };
        if hi == 0 && lo != u32::MAX {
            return lo;
        }
    }
    match word(0) {
        Some(t) if t != u32::MAX => t,
        _ => 0,
    }
}

/// Build the object list, choosing one page where the lookup tables hold
/// several live index pages for the same object and span (an interrupted
/// update leaves the old and the new copy): the copy referencing more live
/// data pages wins, then one with a committed size, then the lower page.
fn load_objects(dev: &mut dyn BlockDevice, l: &Layout, scanned: &Scan) -> Result<Vec<Object>> {
    let g = &l.g;
    let mut objects = Vec::new();
    let mut page = vec![0; g.ps];
    let mut best = vec![0; g.ps];
    for (&id, pages) in &scanned.ix {
        // Pick the header.
        let mut chosen: Option<(u64, bool, u32)> = None;
        let heads: Vec<&IxPage> = pages
            .iter()
            .filter(|p| p.span == 0 && p.flags & FLAG_IXDELE != 0)
            .collect();
        for p in &heads {
            dev.read_at(u64::from(p.pix) * g.ps as u64, &mut page)?;
            let refs = if heads.len() > 1 {
                live_refs(
                    &page,
                    l.hdr_tab,
                    l.pixw,
                    g.be,
                    l.hdr_cap(),
                    id,
                    &scanned.lut,
                )
            } else {
                0
            };
            let sized = get(&page, g.ix_base(), 4, g.be) != Some(UNDEFINED_LEN);
            if chosen.is_none_or(|(r, s, _)| (refs, sized) > (r, s)) {
                chosen = Some((refs, sized, p.pix));
                std::mem::swap(&mut page, &mut best);
            }
        }
        let Some((_, _, hdr_pix)) = chosen else {
            continue;
        };
        let size = get(&best, g.ix_base(), 4, g.be).unwrap_or(UNDEFINED_LEN);
        let size = if size == UNDEFINED_LEN { 0 } else { size };
        let name = best
            .get(g.name_off()..g.name_off() + l.name_len)
            .unwrap_or(&[]);
        let name = name.split(|&b| b == 0).next().unwrap_or(&[]).to_vec();
        let meta_off = g.name_off() + l.name_len;
        let meta = best
            .get(meta_off..meta_off + l.meta_len)
            .unwrap_or(&[])
            .to_vec();

        // Then the further index pages, one per span.
        let mut rest: Vec<&IxPage> = pages.iter().filter(|p| p.span != 0).collect();
        rest.sort_by_key(|p| (p.span, p.pix));
        let mut ix: Vec<(u32, u32)> = Vec::with_capacity(rest.len());
        let mut i = 0;
        while let Some(first) = rest.get(i) {
            let same = rest
                .get(i..)
                .map_or(0, |r| r.iter().take_while(|p| p.span == first.span).count());
            let mut pick = (0, first.pix);
            if same > 1 {
                for p in rest.iter().skip(i).take(same) {
                    dev.read_at(u64::from(p.pix) * g.ps as u64, &mut page)?;
                    let refs = live_refs(
                        &page,
                        g.ix_base(),
                        l.pixw,
                        g.be,
                        l.ix_cap(),
                        id,
                        &scanned.lut,
                    );
                    if refs > pick.0 {
                        pick = (refs, p.pix);
                    }
                }
            }
            ix.push((first.span, pick.1));
            i += same.max(1);
        }
        objects.push(Object {
            id,
            name,
            // A committed size never exceeds what the device can hold.
            size: u64::from(size).min(l.total_pages * g.data_per_page() as u64),
            ty: best.get(g.ix_base() + 4).copied().unwrap_or(0),
            mtime: meta_mtime(&meta, g.be),
            meta,
            hdr_pix,
            ix,
        });
    }
    Ok(objects)
}

/// Present the flat namespace as a tree; node 0 is the root.
fn build_tree(objects: &[Object]) -> Vec<Node> {
    let mut nodes = vec![Node {
        parent: 0,
        kind: Kind::Dir(BTreeMap::new()),
    }];
    for (index, o) in objects.iter().enumerate() {
        let name = String::from_utf8_lossy(&o.name);
        let parts: Vec<&str> = name.split('/').filter(|s| !s.is_empty()).collect();
        let Some((leaf, dirs)) = parts.split_last() else {
            continue;
        };
        if parts.iter().any(|p| *p == "." || *p == "..") {
            continue;
        }
        let mut cur = 0;
        for part in dirs {
            cur = child_dir(&mut nodes, cur, part);
        }
        if o.ty == TYPE_DIR {
            child_dir(&mut nodes, cur, leaf);
            continue;
        }
        let next = nodes.len();
        if let Some(Kind::Dir(children)) = nodes.get_mut(cur).map(|n| &mut n.kind)
            && !children.contains_key(*leaf)
        {
            children.insert((*leaf).to_string(), next);
            nodes.push(Node {
                parent: cur,
                kind: Kind::Obj(index),
            });
        }
    }
    nodes
}

/// Get or create directory `name` under directory `parent`. A file already
/// holding the name is replaced: the directory hides it.
fn child_dir(nodes: &mut Vec<Node>, parent: usize, name: &str) -> usize {
    let next = nodes.len();
    let Some(Kind::Dir(children)) = nodes.get_mut(parent).map(|n| &mut n.kind) else {
        return parent;
    };
    let existing = children.get(name).copied();
    let slot = match existing {
        Some(i) => i,
        None => {
            children.insert(name.to_string(), next);
            nodes.push(Node {
                parent,
                kind: Kind::Dir(BTreeMap::new()),
            });
            return next;
        }
    };
    if let Some(node) = nodes.get_mut(slot)
        && matches!(node.kind, Kind::Obj(_))
    {
        node.kind = Kind::Dir(BTreeMap::new());
    }
    slot
}

/// A seekable SPIFFS file. Data pages are located through the object's
/// index pages on demand; a span whose index entry is free reads as zeros.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    layout: Layout,
    id: u32,
    hdr_pix: u32,
    ix: Vec<(u32, u32)>,
    len: u64,
    pos: u64,
    /// Index span whose page is held in `table`.
    cached: Option<u64>,
    table: Vec<u8>,
    /// Data page whose header was last checked.
    verified: Option<u32>,
}

impl FileReader<'_> {
    /// The page holding data span `span`, or `None` for a hole.
    fn data_page(&mut self, span: u64) -> io::Result<Option<u32>> {
        let l = &self.layout;
        let (ix_span, slot, base) = if span < l.hdr_cap() {
            (0, span, l.hdr_tab)
        } else {
            let rest = span - l.hdr_cap();
            (1 + rest / l.ix_cap(), rest % l.ix_cap(), l.g.ix_base())
        };
        let pix = if ix_span == 0 {
            self.hdr_pix
        } else {
            let found = u32::try_from(ix_span)
                .ok()
                .and_then(|s| self.ix.binary_search_by_key(&s, |e| e.0).ok())
                .and_then(|i| self.ix.get(i));
            match found {
                Some(e) => e.1,
                None => return Ok(None),
            }
        };
        if self.cached != Some(ix_span) {
            self.cached = None;
            self.table.resize(l.g.ps, 0);
            self.dev
                .read_at(u64::from(pix) * l.g.ps as u64, &mut self.table)
                .map_err(io::Error::other)?;
            self.cached = Some(ix_span);
        }
        let entry = get(&self.table, base + slot as usize * l.pixw, l.pixw, l.g.be);
        match entry {
            Some(e) if e != free_value(l.pixw) => {
                if u64::from(e) >= l.total_pages {
                    return Err(io::Error::other(invalid("data page outside the image")));
                }
                Ok(Some(e))
            }
            _ => Ok(None),
        }
    }
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let g = self.layout.g;
        let dps = g.data_per_page() as u64;
        let within = self.pos % dps;
        let n = self
            .len
            .saturating_sub(self.pos)
            .min(dps - within)
            .min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        let span = self.pos / dps;
        let buf = &mut buf[..n];
        match self.data_page(span)? {
            None => buf.fill(0),
            Some(pix) => {
                let at = u64::from(pix) * g.ps as u64;
                if self.verified != Some(pix) {
                    let mut hdr = [0u8; 9];
                    let hdr = &mut hdr[..g.hdr_len()];
                    self.dev.read_at(at, hdr).map_err(io::Error::other)?;
                    let want = span & u64::from(free_value(g.spanw));
                    if get(hdr, 0, g.idw, g.be) != Some(self.id)
                        || get(hdr, g.idw, g.spanw, g.be).map(u64::from) != Some(want)
                    {
                        return Err(io::Error::other(invalid(
                            "index entry points at a page of another object",
                        )));
                    }
                    self.verified = Some(pix);
                }
                self.dev
                    .read_at(at + g.hdr_len() as u64 + within, buf)
                    .map_err(io::Error::other)?;
            }
        }
        self.pos += n as u64;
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
            io::Error::new(io::ErrorKind::InvalidInput, "spiffs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_prefers_common_configurations() {
        let none = Options::default();
        // 16-bit ids: the name starts at 13.
        assert_eq!(derive(45, 13, 2, &none), Some((32, 0, false)));
        assert_eq!(derive(49, 13, 2, &none), Some((32, 4, false)));
        assert_eq!(derive(46, 13, 2, &none), Some((32, 0, true)));
        assert_eq!(derive(50, 13, 2, &none), Some((32, 4, true)));
        assert_eq!(derive(53, 13, 2, &none), Some((32, 8, false)));
        assert_eq!(derive(77, 13, 2, &none), Some((64, 0, false)));
        assert_eq!(derive(29, 13, 2, &none), Some((16, 0, false)));
        let pinned = Options {
            obj_name_len: Some(64),
            ..Options::default()
        };
        assert_eq!(derive(81, 13, 2, &pinned), Some((64, 4, false)));
        assert_eq!(derive(45, 13, 2, &pinned), None);
    }

    #[test]
    fn geometry_matches_spiffs_macros() {
        let g = Geom {
            ps: 256,
            bs: 65536,
            idw: 2,
            spanw: 2,
            be: false,
        };
        assert_eq!((g.lookup_pages(), g.entries()), (2, 254));
        assert_eq!((g.hdr_len(), g.ix_base(), g.name_off()), (5, 8, 13));
        assert_eq!(g.magic(), 0x0529 ^ 256);
        let g = Geom {
            bs: 4096,
            idw: 4,
            spanw: 4,
            ..g
        };
        assert_eq!((g.lookup_pages(), g.entries()), (1, 15));
        assert_eq!((g.hdr_len(), g.ix_base(), g.name_off()), (9, 12, 17));
    }
}
