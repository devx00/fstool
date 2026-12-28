//! Read QNX embedded transaction filesystems (ETFS: `mketfs`, `fs-etfs-*`).
//!
//! ETFS is a log: the medium is a sequence of fixed-size *clusters*, each
//! tagged with a transaction record saying which file and which cluster of
//! that file it holds. Nothing is updated in place; mounting means reading
//! every record and keeping, per `(fid, cluster)`, the newest one.
//!
//! ```text
//! transaction   fid u32 | cluster u32 | nclusters u16 | tacode u8 | dacode u8
//!               | sequence u32                      (all little-endian)
//! ```
//!
//! * `sequence` is assigned per erase block, so order is `(sequence,
//!   position on the medium)`.
//! * A transaction of `n` clusters is written as `n` consecutive records
//!   counting `nclusters` down from `n` to 1; one that does not reach 1 was
//!   interrupted and is discarded as a whole.
//! * `tacode`/`dacode` are the driver's verdict on the record and the data
//!   (low nibble: 0 ok, 1 ECC-corrected, 2 erased, 3 all-ones, 5 data
//!   error, 6 device error, 7 bad block); only 0 and 1 are live.
//!
//! File 1 (`.filetable`) is an array of 64-byte entries indexed by fid:
//!
//! ```text
//! file entry   efid u16 | pfid u16 | mode | uid | gid | atime | mtime | ctime
//!              | size (u32 each) | name[32]
//! name entry   efid = 0x8000 | pfid = owning fid | name[59] | type u8 (0)
//! ```
//!
//! `pfid` is the parent directory (0xffff: unused), `efid` the entry that
//! continues a name longer than 32 bytes. Fids 0-5 are the root, the
//! `.filetable`, `.badblks`, `.counts`, `.lost+found` and `.reserved`. A
//! symbolic link keeps its target in its first cluster.
//!
//! Three image forms are read (see [`Layout`]): the `mketfs` / `etfsctl -R`
//! form with the 16-byte record above after every cluster, and raw NAND
//! dumps with the spare (OOB) area of the stock 2048-byte and 512-byte page
//! drivers. Each may have the records interleaved or collected behind the
//! data ([`Options::separate_spare`]).

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(QnxEtfs, "qnx-etfs");

const TRANS: u64 = 16;
const ENTRY: usize = 64;
const NAME_SHORT: usize = 32;
const NAME_EXT: usize = 59;
const NAME_MAX: u32 = (NAME_SHORT + NAME_EXT) as u32;
const EXTENSION: u16 = 0x8000;
const UNUSED: u16 = 0xffff;
const FID_ROOT: u32 = 0;
const FID_FILETABLE: u32 = 1;
/// Cluster sizes tried for the transaction form, likeliest first.
const CLUSTER_SIZES: [u32; 7] = [1024, 2048, 4096, 8192, 16384, 512, 32768];
/// Records examined per candidate geometry by [`probe`].
const PROBE_RECORDS: u64 = 4096;
/// Records sampled to find out which checksum a raw dump uses.
const CRC_SAMPLE: usize = 4096;
const MAX_SYMLINK: u64 = 4096;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("qnx-etfs: {reason}"))
}

fn le16(b: &[u8], off: usize) -> u16 {
    let mut w = [0; 2];
    if let Some(s) = b.get(off..off.saturating_add(2)) {
        w.copy_from_slice(s);
    }
    u16::from_le_bytes(w)
}

fn le32(b: &[u8], off: usize) -> u32 {
    let mut w = [0; 4];
    if let Some(s) = b.get(off..off.saturating_add(4)) {
        w.copy_from_slice(s);
    }
    u32::from_le_bytes(w)
}

/// How an image stores clusters and their transaction records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Each cluster followed by the 16-byte transaction record: what
    /// `mketfs` writes and `etfsctl -R` reads back.
    Transaction,
    /// Raw NAND, 2048-byte pages with a 64-byte spare area per page (one
    /// page per cluster), in the layout of the stock `nand2048` drivers:
    /// `nclusters` at 46, cluster bits 16-23 at 47, `sequence` at 48, `fid`
    /// at 52, cluster bits 0-15 at 54, data CRC at 56, record CRC-32 at 60.
    Nand2048,
    /// Raw NAND, 512-byte pages with a 16-byte spare area, two pages per
    /// 1024-byte cluster. The first page's spare holds `sequence` at 0,
    /// cluster bits 16-23 at 4, the bad-block mark at 5, `fid` at 6, cluster
    /// bits 0-15 at 8, `nclusters` at 12 and a record CRC-16 at 14.
    Nand512,
}

impl Layout {
    /// Spare bytes kept per cluster.
    fn spare(self) -> u64 {
        match self {
            Layout::Transaction => TRANS,
            Layout::Nand2048 => 64,
            Layout::Nand512 => 32,
        }
    }
}

/// Settings for [`QnxEtfs::open_with`]. Everything left unset is detected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Image form; `None` tries each.
    pub layout: Option<Layout>,
    /// Cluster size in bytes for [`Layout::Transaction`] (the NAND forms
    /// fix it); `None` tries the usual sizes.
    pub cluster_size: Option<u32>,
    /// Whether the records are collected behind all cluster data
    /// (`Some(true)`) or follow each cluster (`Some(false)`); `None` tries
    /// both.
    pub separate_spare: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Geometry {
    layout: Layout,
    cluster: u32,
    separate: bool,
    /// Clusters on the device.
    count: u64,
}

impl Geometry {
    fn new(layout: Layout, cluster: u32, separate: bool, total: u64) -> Option<Self> {
        let record = u64::from(cluster) + layout.spare();
        let count = total / record;
        (count > 0 && count <= u64::from(u32::MAX)).then_some(Self {
            layout,
            cluster,
            separate,
            count,
        })
    }

    fn record(&self) -> u64 {
        u64::from(self.cluster) + self.layout.spare()
    }

    /// Device offset of the spare bytes of cluster `index`.
    fn spare_off(&self, index: u64) -> u64 {
        if self.separate {
            self.count * u64::from(self.cluster) + index * self.layout.spare()
        } else {
            match self.layout {
                // The record lives in the first page's spare.
                Layout::Nand512 => index * self.record() + 512,
                _ => index * self.record() + u64::from(self.cluster),
            }
        }
    }

    /// Read cluster bytes `[pos, pos + buf.len())` of cluster `index`.
    fn read_data(
        &self,
        dev: &mut dyn BlockDevice,
        index: u64,
        pos: u32,
        buf: &mut [u8],
    ) -> Result<()> {
        let base = if self.separate {
            index * u64::from(self.cluster)
        } else {
            index * self.record()
        };
        if self.layout == Layout::Nand512 && !self.separate {
            // page | spare | page | spare
            let first = (512u32.saturating_sub(pos) as usize).min(buf.len());
            let (a, b) = buf.split_at_mut(first);
            if !a.is_empty() {
                dev.read_at(base + u64::from(pos), a)?;
            }
            if !b.is_empty() {
                let pos = u64::from(pos.max(512));
                dev.read_at(base + 16 + pos, b)?;
            }
            Ok(())
        } else {
            dev.read_at(base + u64::from(pos), buf)
        }
    }
}

/// A live transaction record.
#[derive(Clone, Copy)]
struct Trans {
    /// Position of the cluster on the medium.
    index: u32,
    fid: u32,
    cluster: u32,
    nclusters: u16,
    sequence: u32,
}

/// What one spare area holds.
enum Spare {
    /// Erased, bad, or flagged unreadable by the driver.
    Dead,
    /// Decodes, but not into anything ETFS writes.
    Garbage,
    Live {
        fid: u32,
        cluster: u32,
        nclusters: u16,
        sequence: u32,
    },
}

fn plausible(fid: u32, cluster: u32, nclusters: u16, sequence: u32) -> Spare {
    // Fids index the file table through 16-bit links with the top bit
    // reserved, and file sizes are 32 bits.
    if fid >= u32::from(EXTENSION) || nclusters == 0 || cluster >= 1 << 24 {
        Spare::Garbage
    } else {
        Spare::Live {
            fid,
            cluster,
            nclusters,
            sequence,
        }
    }
}

fn decode(layout: Layout, raw: &[u8]) -> Spare {
    match layout {
        Layout::Transaction => {
            let (ta, da) = (raw[10] & 0x0f, raw[11] & 0x0f);
            if ta > 1 {
                return Spare::Dead;
            }
            if da > 7 {
                return Spare::Garbage;
            }
            if da > 1 {
                return Spare::Dead;
            }
            plausible(le32(raw, 0), le32(raw, 4), le16(raw, 8), le32(raw, 12))
        }
        Layout::Nand2048 => {
            if raw[0] != 0xff || raw[1] != 0xff || raw[40..64].iter().all(|&b| b == 0xff) {
                return Spare::Dead;
            }
            let cluster = u32::from(le16(raw, 54)) | (u32::from(raw[47]) << 16);
            plausible(
                u32::from(le16(raw, 52)),
                cluster,
                u16::from(raw[46]),
                le32(raw, 48),
            )
        }
        Layout::Nand512 => {
            if raw[5] != 0xff || (raw[..13].iter().all(|&b| b == 0xff) && raw[14..16] == [0xff; 2])
            {
                return Spare::Dead;
            }
            let cluster = u32::from(le16(raw, 8)) | (u32::from(raw[4]) << 16);
            plausible(
                u32::from(le16(raw, 6)),
                cluster,
                u16::from(raw[12]),
                le32(raw, 0),
            )
        }
    }
}

/// Bitwise CRC-16 with the parameters of the common variants.
fn crc16(data: &[u8], poly: u16, init: u16, reflect: bool) -> u16 {
    let mut crc = init;
    for &byte in data {
        if reflect {
            crc ^= u16::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ poly.reverse_bits()
                } else {
                    crc >> 1
                };
            }
        } else {
            crc ^= u16::from(byte) << 8;
            for _ in 0..8 {
                crc = if crc & 0x8000 != 0 {
                    (crc << 1) ^ poly
                } else {
                    crc << 1
                };
            }
        }
    }
    crc
}

/// Number of record-checksum variants [`record_crc_ok`] knows per layout.
const CRC_VARIANTS: usize = 4;

/// Whether the record checksum of a raw spare area matches under variant
/// `variant`. The drivers take the function from the ETFS library, which is
/// not published, so the reader finds out per image which one fits.
fn record_crc_ok(layout: Layout, raw: &[u8], variant: usize) -> bool {
    match layout {
        Layout::Transaction => true,
        Layout::Nand2048 => {
            let stored = le32(raw, 60);
            let mut body = [0; 60];
            body.copy_from_slice(&raw[..60]);
            if variant & 1 != 0 {
                // The erase signature shares the first page of a block
                // with a record computed before it was punched in.
                body[32..40].fill(0xff);
            }
            let crc = crate::crc::crc32(&body);
            stored == if variant & 2 != 0 { !crc } else { crc }
        }
        Layout::Nand512 => {
            let (poly, init, reflect) = [
                (0x8005, 0, true),
                (0x1021, 0xffff, false),
                (0x1021, 0, false),
                (0x1021, 0, true),
            ][variant % CRC_VARIANTS];
            le16(raw, 14) == crc16(&raw[..14], poly, init, reflect)
        }
    }
}

/// One entry of the file table.
struct File {
    pfid: u16,
    mode: u32,
    uid: u32,
    gid: u32,
    atime: u32,
    mtime: u32,
    ctime: u32,
    size: u32,
    name: Vec<u8>,
}

impl File {
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
}

/// An opened ETFS image.
pub struct QnxEtfs {
    geometry: Geometry,
    /// Newest medium position per `(fid, cluster)`.
    clusters: BTreeMap<(u32, u32), u32>,
    /// The file table by fid; `None` for unused and name-extension slots.
    files: Vec<Option<File>>,
    /// Child fids per directory fid, in fid order.
    children: Vec<Vec<u32>>,
}

/// Whether the device holds an ETFS image: a geometry under which the
/// transaction records decode and one of them carries the first cluster of
/// a `.filetable` whose entries 0 and 1 are the root and the table itself.
/// Only the first [`PROBE_RECORDS`] clusters are examined.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    Ok(detect(dev, Options::default(), PROBE_RECORDS)?.is_some())
}

/// Open an ETFS image; see [`QnxEtfs::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<QnxEtfs> {
    QnxEtfs::open(dev)
}

/// Whether the cluster at `index` starts a file table.
fn is_filetable(dev: &mut dyn BlockDevice, g: &Geometry, index: u64) -> Result<bool> {
    let mut head = [0; 2 * ENTRY];
    g.read_data(dev, index, 0, &mut head)?;
    Ok(le16(&head, 0) == 0
        && le16(&head, 2) == 0
        && le32(&head, 4) & S_IFMT == S_IFDIR
        && le16(&head, ENTRY + 2) == 0
        && head[ENTRY + 32..].starts_with(b".filetable\0"))
}

/// Find a geometry that `options` allow and the first `limit` records
/// confirm.
fn detect(dev: &mut dyn BlockDevice, options: Options, limit: u64) -> Result<Option<Geometry>> {
    let total = dev.total_size();
    let layouts = [Layout::Transaction, Layout::Nand2048, Layout::Nand512];
    for layout in layouts {
        if options.layout.is_some_and(|l| l != layout) {
            continue;
        }
        let sizes: &[u32] = match layout {
            Layout::Transaction => &CLUSTER_SIZES,
            Layout::Nand2048 => &[2048],
            Layout::Nand512 => &[1024],
        };
        let wanted = options
            .cluster_size
            .filter(|_| layout == Layout::Transaction);
        let sizes = wanted.as_slice().iter().chain(sizes);
        for &cluster in sizes.take(if wanted.is_some() { 1 } else { usize::MAX }) {
            // 64-byte table entries, and a 32-bit cluster arithmetic.
            if cluster < 2 * ENTRY as u32 || cluster > 1 << 20 || cluster % ENTRY as u32 != 0 {
                return Err(Error::InvalidArgument(
                    "qnx-etfs: cluster size must be a multiple of 64 between 128 and 1 MiB".into(),
                ));
            }
            for separate in [false, true] {
                if options.separate_spare.is_some_and(|s| s != separate) {
                    continue;
                }
                let Some(g) = Geometry::new(layout, cluster, separate, total) else {
                    continue;
                };
                // Without a hint, a foreign size rules the geometry out.
                let exact = total.is_multiple_of(g.record());
                let hinted = options.layout.is_some()
                    && (layout != Layout::Transaction || options.cluster_size.is_some());
                if !exact && !hinted {
                    continue;
                }
                if confirm(dev, &g, limit, !hinted)? {
                    return Ok(Some(g));
                }
            }
        }
    }
    Ok(None)
}

/// Check the first `limit` records under `g`: one must hold the start of a
/// file table and, when the geometry is a guess (`strict`), none may be
/// garbage.
fn confirm(dev: &mut dyn BlockDevice, g: &Geometry, limit: u64, strict: bool) -> Result<bool> {
    let mut raw = [0; 64];
    let raw = &mut raw[..g.layout.spare().min(64) as usize];
    let mut table = false;
    for index in 0..g.count.min(limit) {
        dev.read_at(g.spare_off(index), raw)?;
        match decode(g.layout, raw) {
            Spare::Dead => {}
            Spare::Garbage if strict => return Ok(false),
            Spare::Garbage => {}
            Spare::Live { fid, cluster, .. } => {
                if !table && fid == FID_FILETABLE && cluster == 0 {
                    table = is_filetable(dev, g, index)?;
                }
            }
        }
    }
    Ok(table)
}

impl QnxEtfs {
    /// Open an ETFS image, detecting its form and cluster size.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open an ETFS image with the geometry (partly) given.
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let geometry = detect(dev, options, u64::MAX)?
            .ok_or_else(|| invalid("no geometry yields a file table"))?;
        let clusters = Self::replay(dev, &geometry)?;
        let mut fs = Self {
            geometry,
            clusters,
            files: Vec::new(),
            children: Vec::new(),
        };
        fs.load_table(dev)?;
        Ok(fs)
    }

    /// Read every record and reduce them to the newest cluster per file.
    fn replay(dev: &mut dyn BlockDevice, g: &Geometry) -> Result<BTreeMap<(u32, u32), u32>> {
        let spare = g.layout.spare() as usize;
        let mut raw = [0; 64];
        let raw = &mut raw[..spare.min(64)];
        let mut live: Vec<Trans> = Vec::new();
        // Per checksum variant, how many of the sampled records it fits.
        let mut fits = [0usize; CRC_VARIANTS];
        let mut mask: Vec<u8> = Vec::new();
        for index in 0..g.count {
            dev.read_at(g.spare_off(index), raw)?;
            if let Spare::Live {
                fid,
                cluster,
                nclusters,
                sequence,
            } = decode(g.layout, raw)
            {
                if g.layout != Layout::Transaction {
                    let mut bits = 0;
                    for (variant, fit) in fits.iter_mut().enumerate() {
                        if record_crc_ok(g.layout, raw, variant) {
                            bits |= 1 << variant;
                            if live.len() < CRC_SAMPLE {
                                *fit += 1;
                            }
                        }
                    }
                    mask.push(bits);
                }
                live.push(Trans {
                    // `count` fits in 32 bits.
                    index: index as u32,
                    fid,
                    cluster,
                    nclusters,
                    sequence,
                });
            }
        }
        // Enforce the record checksum once a variant explains most of the
        // sample; otherwise the dump's checksum is unknown and not used.
        if g.layout != Layout::Transaction {
            let sample = live.len().min(CRC_SAMPLE);
            let best = (0..CRC_VARIANTS).max_by_key(|&v| fits[v]).unwrap_or(0);
            if sample > 0 && fits[best] * 2 > sample {
                // Variants 0/1 of the 2048 layout differ only in how the
                // erase signature is treated; both are the same function.
                let accept: u8 = match g.layout {
                    Layout::Nand2048 => 3 << (best & 2),
                    _ => 1 << best,
                };
                let mut keep = mask.iter().map(|m| m & accept != 0);
                live.retain(|_| keep.next().unwrap_or(false));
            }
        }

        // Drop transactions that never reached their last cluster.
        let mut complete = Vec::with_capacity(live.len());
        let mut start = 0;
        for i in 0..live.len() {
            let t = live[i];
            let continues = live.get(i + 1).is_some_and(|n| {
                n.index == t.index.wrapping_add(1)
                    && n.fid == t.fid
                    && n.sequence == t.sequence
                    && n.cluster == t.cluster.wrapping_add(1)
                    && n.nclusters.wrapping_add(1) == t.nclusters
            });
            if !continues {
                if t.nclusters == 1 {
                    complete.extend_from_slice(&live[start..=i]);
                }
                start = i + 1;
            }
        }
        // Stable: equal sequences keep medium order.
        complete.sort_by_key(|t| t.sequence);
        let mut clusters = BTreeMap::new();
        for t in complete {
            clusters.insert((t.fid, t.cluster), t.index);
        }
        Ok(clusters)
    }

    /// Parse the file table and link children to their directories.
    fn load_table(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let cluster = self.geometry.cluster as usize;
        let last = self
            .clusters
            .range((FID_FILETABLE, 0)..=(FID_FILETABLE, u32::MAX))
            .next_back()
            .map(|(&(_, c), _)| c)
            .ok_or_else(|| invalid("no file table"))?;
        let per_cluster = cluster / ENTRY;
        // Fids are 15 bits, so nothing beyond that many entries is a file.
        let slots = ((last as usize + 1).saturating_mul(per_cluster)).min(usize::from(EXTENSION));
        let mut raw: Vec<Option<[u8; ENTRY]>> = Vec::new();
        let mut buf = vec![0; cluster];
        for c in 0..slots.div_ceil(per_cluster) as u32 {
            match self.clusters.get(&(FID_FILETABLE, c)) {
                Some(&index) => {
                    self.geometry
                        .read_data(dev, u64::from(index), 0, &mut buf)?;
                    raw.extend(buf.as_chunks::<ENTRY>().0.iter().copied().map(Some));
                }
                None => raw.extend(std::iter::repeat_n(None, per_cluster)),
            }
        }
        raw.truncate(slots);

        fn strz(b: &[u8]) -> &[u8] {
            b.split(|&c| c == 0).next().unwrap_or(&[])
        }
        fn ext_name(raw: &[Option<[u8; ENTRY]>], owner: usize, efid: u16) -> &[u8] {
            match raw.get(usize::from(efid)) {
                Some(Some(e))
                    if le16(e, 0) == EXTENSION
                        && usize::from(le16(e, 2)) == owner
                        && e[ENTRY - 1] == 0 =>
                {
                    strz(&e[4..4 + NAME_EXT])
                }
                _ => &[],
            }
        }
        self.files = raw
            .iter()
            .enumerate()
            .map(|(fid, slot)| {
                let e = slot.as_ref()?;
                let (efid, pfid) = (le16(e, 0), le16(e, 2));
                if efid == EXTENSION || efid == UNUSED || pfid == UNUSED {
                    return None;
                }
                let mut name = strz(&e[32..32 + NAME_SHORT]).to_vec();
                if efid != 0 {
                    name.extend_from_slice(ext_name(&raw, fid, efid));
                }
                Some(File {
                    pfid,
                    mode: le32(e, 4),
                    uid: le32(e, 8),
                    gid: le32(e, 12),
                    atime: le32(e, 16),
                    mtime: le32(e, 20),
                    ctime: le32(e, 24),
                    size: le32(e, 28),
                    name,
                })
            })
            .collect();
        if !self.file(FID_ROOT).is_some_and(File::is_dir) {
            return Err(invalid("file table has no root directory"));
        }
        self.children = vec![Vec::new(); self.files.len()];
        for fid in 1..self.files.len() {
            let Some(f) = &self.files[fid] else { continue };
            // Entries whose parent is gone or is not a directory are
            // unreachable, as they are on a mounted filesystem.
            if self.file(u32::from(f.pfid)).is_some_and(File::is_dir)
                && !f.name.is_empty()
                && let Some(list) = self.children.get_mut(usize::from(f.pfid))
            {
                list.push(fid as u32);
            }
        }
        Ok(())
    }

    fn file(&self, fid: u32) -> Option<&File> {
        self.files.get(fid as usize)?.as_ref()
    }

    /// Cluster size in bytes.
    pub fn cluster_size(&self) -> u32 {
        self.geometry.cluster
    }

    /// The image form in use.
    pub fn layout(&self) -> Layout {
        self.geometry.layout
    }

    /// Whether the transaction records are collected behind the data.
    pub fn separate_spare(&self) -> bool {
        self.geometry.separate
    }

    fn stats(&self) -> crate::fs::StatFs {
        let used = self.clusters.len() as u64;
        let free = self.geometry.count.saturating_sub(used);
        crate::fs::StatFs {
            block_size: self.geometry.cluster,
            blocks: self.geometry.count,
            blocks_free: free,
            blocks_avail: free,
            inodes: self.files.len() as u64,
            inodes_free: self.files.iter().filter(|f| f.is_none()).count() as u64,
            name_max: NAME_MAX,
        }
    }

    fn attrs(&self, fid: u32, f: &File) -> FileAttrs {
        let kind = match f.mode & S_IFMT {
            S_IFDIR => EntryKind::Dir,
            0o100000 => EntryKind::Regular,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => EntryKind::Unknown,
        };
        let size = match kind {
            EntryKind::Regular | EntryKind::Symlink => u64::from(f.size),
            _ => 0,
        };
        let nlink = if kind == EntryKind::Dir {
            let subdirs = self.children.get(fid as usize).map_or(0, |c| {
                c.iter()
                    .filter(|&&c| self.file(c).is_some_and(File::is_dir))
                    .count()
            });
            2 + subdirs as u32
        } else {
            1
        };
        FileAttrs {
            kind,
            mode: (f.mode & 0o7777) as u16,
            uid: f.uid,
            gid: f.gid,
            size,
            blocks: size.div_ceil(512),
            nlink,
            atime: f.atime,
            mtime: f.mtime,
            ctime: f.ctime,
            // The file table has no device-number field.
            rdev: 0,
            inode: fid,
        }
    }

    fn resolve(&self, path: &str) -> Result<(u32, &File)> {
        let missing = || Error::InvalidArgument(format!("qnx-etfs: missing {path:?}"));
        let mut fid = FID_ROOT;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            fid = self
                .children
                .get(fid as usize)
                .and_then(|list| {
                    list.iter().copied().find(|&c| {
                        self.file(c)
                            .is_some_and(|f| f.name.as_slice() == part.as_bytes())
                    })
                })
                .ok_or_else(missing)?;
        }
        Ok((fid, self.file(fid).ok_or_else(missing)?))
    }

    /// Resolve a path; symbolic links are not followed.
    fn lookup(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let (fid, f) = self.resolve(path)?;
        Ok(Node {
            attrs: self.attrs(fid, f),
        })
    }

    /// List the children of a directory.
    pub fn list_path(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let (fid, f) = self.resolve(path)?;
        if !f.is_dir() {
            return Err(Error::InvalidArgument("qnx-etfs: not a directory".into()));
        }
        let list = self.children.get(fid as usize).map_or(&[][..], |v| v);
        Ok(list
            .iter()
            .filter_map(|&c| {
                let f = self.file(c)?;
                let a = self.attrs(c, f);
                Some(DirEntry {
                    name: String::from_utf8_lossy(&f.name).into_owned(),
                    inode: c,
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

    fn reader<'a>(&self, dev: &'a mut dyn BlockDevice, fid: u32, len: u64) -> FileReader<'a> {
        let map = self
            .clusters
            .range((fid, 0)..=(fid, u32::MAX))
            .map(|(&(_, c), &index)| (c, index))
            .collect();
        FileReader {
            dev,
            geometry: self.geometry,
            map,
            len,
            pos: 0,
        }
    }

    /// Open a seekable regular-file reader. Clusters no transaction ever
    /// wrote read as zeros.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let (fid, f) = self.resolve(path)?;
        if f.mode & S_IFMT != 0o100000 {
            return Err(Error::InvalidArgument(
                "qnx-etfs: expected a regular file".into(),
            ));
        }
        Ok(self.reader(dev, fid, u64::from(f.size)))
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let (fid, f) = self.resolve(path)?;
        if f.mode & S_IFMT != 0o120000 {
            return Err(Error::InvalidArgument(
                "qnx-etfs: expected a symbolic link".into(),
            ));
        }
        let len = u64::from(f.size);
        if len > MAX_SYMLINK {
            return Err(invalid("symbolic link too long"));
        }
        let mut buf = Vec::new();
        self.reader(dev, fid, len).read_to_end(&mut buf)?;
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        buf.truncate(end);
        String::from_utf8(buf)
            .map_err(|_| Error::Unsupported("qnx-etfs: non-UTF-8 symbolic link".into()))
    }
}

/// A resolved path.
struct Node {
    attrs: FileAttrs,
}

/// A seekable ETFS file.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    geometry: Geometry,
    /// Medium position per file cluster.
    map: BTreeMap<u32, u32>,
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
        let size = u64::from(self.geometry.cluster);
        // `pos < len <= u32::MAX`, so the cluster number fits.
        let (cluster, within) = ((self.pos / size) as u32, (self.pos % size) as u32);
        let n = self
            .len
            .saturating_sub(self.pos)
            .min(size - u64::from(within))
            .min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        match self.map.get(&cluster) {
            Some(&index) => self
                .geometry
                .read_data(&mut *self.dev, u64::from(index), within, &mut buf[..n])
                .map_err(io::Error::other)?,
            None => buf[..n].fill(0),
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
            io::Error::new(io::ErrorKind::InvalidInput, "qnx-etfs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_variants_match_their_check_values() {
        // "123456789" under ARC, CCITT-FALSE, XMODEM and KERMIT.
        let d = b"123456789";
        assert_eq!(crc16(d, 0x8005, 0, true), 0xbb3d);
        assert_eq!(crc16(d, 0x1021, 0xffff, false), 0x29b1);
        assert_eq!(crc16(d, 0x1021, 0, false), 0x31c3);
        assert_eq!(crc16(d, 0x1021, 0, true), 0x2189);
    }
}
