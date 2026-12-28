//! Read QNX embedded flash filesystems (EFS, "FFS3": `mkefs`, `devf-*`).
//!
//! The partition is an array of equally sized *units* (erase blocks). A unit
//! grows from both ends: texts (payloads) upward from offset 0, 32-byte
//! extent headers downward from the end. Header `i` of a unit sits at
//! `unit_end - 32 * (i + 1)`, and an *extent pointer* `(logical unit, index)`
//! names one header. Fields use the byte order named in the unit header.
//!
//! ```text
//! extent header  status[3] u32 | ecc[6] | 0xff | text_offset_hi u8
//!                | text_offset_lo u16 | text_size u16 | next ptr | super ptr
//! status bits    0 NO_WRITE  1 NO_NEXT  2 NO_SUPER  3 NO_SPLIT
//!                4-6 condition (7 free, 3 allocated, 1 deleted, 0 bad)
//!                7 LAST (last header of the unit)  8-9 type (1 sys, 2 dir, 3 file)
//! header 0 text  unit info: size u16 | 'L'/'B' | 0xff | unit_pow2 u16 | 0xffff
//!                | erase_count u32 | boot ptr
//! header 1 text  unit logi: size u16 | logical unit u16 | age u32 | md5[4] u32
//! boot text      size u16 | rev 3.0 | "QSSL_F3S" | unit_index u16 | unit_total u16
//!                | unit_spare u16 | align_pow2 u16 | root ptr
//! entry text     size u16 | moves u8 | namelen u8 | first ptr | name (NUL, padded
//!                to 4) | stat: size u16 | mode u16 | uid | gid | mtime | ctime
//! ```
//!
//! Flash bits only go from 1 to 0, so the driver never rewrites a header: it
//! clears `NO_NEXT` when it links a successor and clears `NO_SUPER` when a
//! newer extent replaces this one (rename, chmod, overwrite, and removal,
//! where the replacement is the entry's successor). Reading therefore means:
//! resolve a pointer through its `super` chain, use that extent, then follow
//! *its* `next`. An entry's `first` pointer leads to the first child entry of
//! a directory or the first data extent of a file or symbolic link; the
//! file size is the sum of its allocated extents. A spare unit carries the
//! unit info but no logical number.
//!
//! Files written through `flashcmp` hold a block-compressed stream, which is
//! inflated transparently (see [`Options::decompress`]).

mod flashcmp;

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(QnxEfs, "qnx-efs");

const SIGNATURE: &[u8; 8] = b"QSSL_F3S";
const HEADER: u64 = 32;
const UNIT_INFO: usize = 16;
const UNIT_LOGI: usize = 24;
const BOOT: usize = 24;
/// Smallest and largest accepted unit size, as a power of two.
const UNIT_POW2: std::ops::RangeInclusive<u16> = 10..=27;
/// Logical unit numbers are 16 bits, with 0xffff meaning "none".
const MAX_UNITS: u64 = 0xfffe;
/// Span searched for a unit header when unit 0 is erased.
const RESCAN_SPAN: u64 = 16 << 20;
const RESCAN_STEP: u64 = 1024;

const NO_NEXT: u16 = 0x0002;
const NO_SUPER: u16 = 0x0004;
const COND: u16 = 0x0070;
const COND_FREE: u16 = 0x0070;
const COND_ALLOC: u16 = 0x0030;
const TYPE: u16 = 0x0300;
const TYPE_DIR: u16 = 0x0200;
const TYPE_SYS: u16 = 0x0100;

const NAME_MAX: u32 = 255;
const MAX_SYMLINK: u64 = 4096;
/// Longest accepted `super` chain behind one pointer.
const MAX_SUPERSEDES: usize = 1 << 16;

const S_IFMT: u16 = 0o170000;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("qnx-efs: {reason}"))
}

/// An extent pointer: `(logical unit, header index)`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Ptr {
    unit: u16,
    index: u16,
}

impl Ptr {
    fn is_null(self) -> bool {
        self.unit == 0xffff || self.index == 0xffff
    }
    fn id(self) -> u32 {
        (u32::from(self.unit) << 16) | u32::from(self.index)
    }
}

/// Byte order of every multi-byte field.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Order {
    Little,
    Big,
}

impl Order {
    fn u16(self, b: &[u8], off: usize) -> u16 {
        let mut w = [0; 2];
        if let Some(s) = b.get(off..off.saturating_add(2)) {
            w.copy_from_slice(s);
        }
        match self {
            Order::Little => u16::from_le_bytes(w),
            Order::Big => u16::from_be_bytes(w),
        }
    }
    fn u32(self, b: &[u8], off: usize) -> u32 {
        let mut w = [0; 4];
        if let Some(s) = b.get(off..off.saturating_add(4)) {
            w.copy_from_slice(s);
        }
        match self {
            Order::Little => u32::from_le_bytes(w),
            Order::Big => u32::from_be_bytes(w),
        }
    }
    fn ptr(self, b: &[u8], off: usize) -> Ptr {
        Ptr {
            unit: self.u16(b, off),
            index: self.u16(b, off + 2),
        }
    }
}

const MD5_S: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
#[rustfmt::skip]
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// The checksum the flash driver stores behind a unit's logical number.
///
/// It is one MD5 compression over the first eight bytes of the record, but
/// not RFC 1321: the chaining value starts at `01234567 89abcdef fedcba89
/// 76543210`, round two mixes with `(x ^ z) | (y & !z)`, the length word
/// holds the record size in bytes, and message words are taken in the
/// filesystem's byte order.
fn logi_md5(order: Order, logi: &[u8]) -> [u32; 4] {
    let mut m = [0u32; 16];
    m[0] = order.u32(logi, 0);
    m[1] = order.u32(logi, 4);
    (m[2], m[14]) = match order {
        Order::Little => (0x80, UNIT_LOGI as u32),
        Order::Big => (0x8000_0000, (UNIT_LOGI as u32) << 24),
    };
    const IV: [u32; 4] = [0x0123_4567, 0x89ab_cdef, 0xfedc_ba89, 0x7654_3210];
    let [mut a, mut b, mut c, mut d] = IV;
    for i in 0..64 {
        let (f, g) = match i / 16 {
            0 => ((b & c) | (!b & d), i),
            1 => ((b ^ d) | (c & !d), (5 * i + 1) % 16),
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let f = f.wrapping_add(a).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
        a = d;
        d = c;
        c = b;
        b = b.wrapping_add(f.rotate_left(MD5_S[(i / 16) * 4 + i % 4]));
    }
    [
        IV[0].wrapping_add(a),
        IV[1].wrapping_add(b),
        IV[2].wrapping_add(c),
        IV[3].wrapping_add(d),
    ]
}

/// A decoded extent header.
#[derive(Clone, Copy)]
struct Head {
    status: u16,
    /// Device offset of the text.
    text: u64,
    size: u16,
    next: Ptr,
    sup: Ptr,
}

impl Head {
    fn cond(&self) -> u16 {
        self.status & COND
    }
    fn kind(&self) -> u16 {
        self.status & TYPE
    }
}

/// One directory entry text.
struct Entry {
    name: Vec<u8>,
    first: Ptr,
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: u32,
    ctime: u32,
}

/// A resolved path.
struct Node {
    attrs: FileAttrs,
    first: Ptr,
}

/// One run of file bytes on the device.
struct Run {
    /// Offset of the run in the stored file.
    start: u64,
    dev: u64,
    len: u16,
}

/// The stored bytes of a file: its allocated extents in order.
struct Body {
    runs: Vec<Run>,
    len: u64,
}

impl Body {
    /// Fill `buf` from offset `pos`; the range must lie inside the body.
    fn read_at(&self, dev: &mut dyn BlockDevice, mut pos: u64, mut buf: &mut [u8]) -> Result<()> {
        let mut idx = self
            .runs
            .partition_point(|r| r.start + u64::from(r.len) <= pos);
        while !buf.is_empty() {
            let run = self
                .runs
                .get(idx)
                .ok_or_else(|| invalid("read past the end of a file"))?;
            let skip = pos - run.start;
            let n = (u64::from(run.len) - skip).min(buf.len() as u64) as usize;
            let (head, rest) = buf.split_at_mut(n);
            dev.read_at(run.dev + skip, head)?;
            buf = rest;
            pos += n as u64;
            idx += 1;
        }
        Ok(())
    }
}

/// Settings for [`QnxEfs::open_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Inflate `flashcmp` streams transparently (the default), as a target
    /// running `inflator` presents them. When `false`, such files read as
    /// the stored stream.
    pub decompress: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { decompress: true }
    }
}

/// An opened EFS partition.
pub struct QnxEfs {
    order: Order,
    unit_size: u64,
    align: u32,
    unit_total: u16,
    unit_spare: u16,
    /// Physical unit index by logical unit number (`u32::MAX`: none).
    units: Vec<u32>,
    /// Upper bound on the extents of the partition, for loop limits.
    max_extents: u64,
    root: Ptr,
    mount: String,
    options: Options,
}

/// What the first header of a unit says about the partition.
struct UnitInfo {
    order: Order,
    pow2: u16,
    boot: Ptr,
}

fn unit_info(raw: &[u8; UNIT_INFO]) -> Option<UnitInfo> {
    let order = match raw[2] {
        b'L' => Order::Little,
        b'B' => Order::Big,
        _ => return None,
    };
    let pow2 = order.u16(raw, 4);
    if usize::from(order.u16(raw, 0)) < UNIT_INFO || raw[3] != 0xff || !UNIT_POW2.contains(&pow2) {
        return None;
    }
    Some(UnitInfo {
        order,
        pow2,
        boot: order.ptr(raw, 12),
    })
}

/// Find the unit geometry: from unit 0, or, when that unit is erased (a
/// reclaim was interrupted), from the first unit header that lies on a
/// boundary of its own unit size.
fn geometry(dev: &mut dyn BlockDevice) -> Result<Option<UnitInfo>> {
    let total = dev.total_size();
    if total < UNIT_INFO as u64 {
        return Ok(None);
    }
    let mut raw = [0; UNIT_INFO];
    dev.read_at(0, &mut raw)?;
    if let Some(info) = unit_info(&raw) {
        return Ok(Some(info));
    }
    if raw != [0xff; UNIT_INFO] {
        return Ok(None);
    }
    let mut off = RESCAN_STEP;
    while off + UNIT_INFO as u64 <= total.min(RESCAN_SPAN) {
        dev.read_at(off, &mut raw)?;
        if let Some(info) = unit_info(&raw)
            && off.is_multiple_of(1 << info.pow2)
        {
            return Ok(Some(info));
        }
        off += RESCAN_STEP;
    }
    Ok(None)
}

/// Whether the device holds an EFS partition: a unit header at offset 0
/// (or, behind an erased first unit, on a unit boundary) and a boot record
/// with the `QSSL_F3S` signature in the unit that header names.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    match QnxEfs::scan(dev, Options::default()) {
        Ok(fs) => Ok(fs.is_some()),
        Err(Error::InvalidImage(_) | Error::Unsupported(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Open an EFS partition; see [`QnxEfs::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<QnxEfs> {
    QnxEfs::open(dev)
}

impl QnxEfs {
    /// Open an EFS partition with the default [`Options`].
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open an EFS partition that starts at offset 0 of `dev`.
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        Self::scan(dev, options)?.ok_or_else(|| invalid("no unit header"))
    }

    /// Map the units and read the boot record. `Ok(None)` when the device
    /// does not start with a unit header at all.
    fn scan(dev: &mut dyn BlockDevice, options: Options) -> Result<Option<Self>> {
        let Some(info) = geometry(dev)? else {
            return Ok(None);
        };
        let order = info.order;
        let unit_size = 1u64 << info.pow2;
        let count = (dev.total_size() / unit_size).min(MAX_UNITS);
        let mut fs = Self {
            order,
            unit_size,
            align: 2,
            unit_total: 0,
            unit_spare: 0,
            units: Vec::new(),
            max_extents: count * (unit_size / HEADER),
            root: Ptr {
                unit: 0xffff,
                index: 0xffff,
            },
            mount: String::new(),
            options,
        };
        // (logical unit, physical unit, checksum valid, age), best copy last.
        let mut found: Vec<(u16, u32, bool, u32)> = Vec::new();
        for unit in 0..count as u32 {
            let base = u64::from(unit) * unit_size;
            let mut raw = [0; UNIT_INFO];
            dev.read_at(base, &mut raw)?;
            if unit_info(&raw).is_none_or(|i| i.order != order || i.pow2 != info.pow2) {
                continue;
            }
            // Header 1 describes the logical-unit record; a spare has none.
            let head = fs.head_at(dev, base, 1)?;
            if head.cond() != COND_ALLOC
                || head.kind() != TYPE_SYS
                || usize::from(head.size) < UNIT_LOGI
            {
                continue;
            }
            let mut logi = [0; UNIT_LOGI];
            dev.read_at(head.text, &mut logi)?;
            let number = order.u16(&logi, 2);
            if number == 0 || number == 0xffff {
                continue;
            }
            let sum = logi_md5(order, &logi);
            let valid = (0..4).all(|i| order.u32(&logi, 8 + 4 * i) == sum[i]);
            found.push((number, unit, valid, order.u32(&logi, 4)));
        }
        // A reclaim leaves two units with one logical number until the old
        // one is erased: prefer an intact record, then the older survivor's
        // successor (higher age), then the later unit.
        found.sort_by_key(|&(number, unit, valid, age)| (number, valid, age, unit));
        let highest = found.last().map_or(0, |f| usize::from(f.0));
        fs.units = vec![u32::MAX; highest + 1];
        for &(number, unit, ..) in &found {
            if let Some(slot) = fs.units.get_mut(usize::from(number)) {
                *slot = unit;
            }
        }

        let boot = fs
            .head(dev, info.boot)?
            .ok_or_else(|| invalid("no unit holds the boot record"))?;
        if boot.cond() != COND_ALLOC || usize::from(boot.size) < BOOT {
            return Err(invalid("boot record is not allocated"));
        }
        let mut raw = [0; BOOT];
        dev.read_at(boot.text, &mut raw)?;
        if &raw[4..12] != SIGNATURE {
            return Err(invalid("bad boot signature"));
        }
        if raw[2] != 3 {
            return Err(Error::Unsupported(format!(
                "qnx-efs: flash filesystem revision {}.{} (only FFS3, revision 3, is supported)",
                raw[2], raw[3]
            )));
        }
        fs.unit_total = order.u16(&raw, 14);
        fs.unit_spare = order.u16(&raw, 16);
        let align = order.u16(&raw, 18);
        if align > 8 {
            return Err(invalid("implausible text alignment"));
        }
        fs.align = u32::from(align);
        fs.root = order.ptr(&raw, 20);
        // Texts of the boot unit were located with the default alignment,
        // which every known image uses; the root is read with the real one.
        let (_, root) = fs.entry(dev, fs.root)?;
        if root.mode & S_IFMT != 0o040000 {
            return Err(invalid("root is not a directory"));
        }
        fs.mount = String::from_utf8_lossy(&root.name).into_owned();
        Ok(Some(fs))
    }

    /// Mountpoint recorded in the root entry (`mkefs` `mount=` attribute).
    pub fn mountpoint(&self) -> &str {
        &self.mount
    }

    /// Size of one unit (erase block) in bytes.
    pub fn unit_size(&self) -> u64 {
        self.unit_size
    }

    /// Whether the partition is big-endian.
    pub fn is_big_endian(&self) -> bool {
        self.order == Order::Big
    }

    /// Units in the partition and how many of them are spares, as recorded
    /// in the boot record.
    pub fn unit_counts(&self) -> (u16, u16) {
        (self.unit_total, self.unit_spare)
    }

    fn stats(&self) -> crate::fs::StatFs {
        // Free space is not tracked on the medium; a read-only view has none.
        crate::fs::StatFs {
            block_size: self.unit_size as u32,
            blocks: u64::from(self.unit_total.saturating_sub(self.unit_spare)),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: 0,
            inodes_free: 0,
            name_max: NAME_MAX,
        }
    }

    /// Decode header `index` of the unit at device offset `base`.
    fn head_at(&self, dev: &mut dyn BlockDevice, base: u64, index: u16) -> Result<Head> {
        let back = HEADER * (u64::from(index) + 1);
        if back > self.unit_size {
            return Err(invalid("extent index outside its unit"));
        }
        let mut raw = [0; HEADER as usize];
        dev.read_at(base + self.unit_size - back, &mut raw)?;
        let o = self.order;
        // The status word is stored three times; take each bit by majority.
        let (a, b, c) = (o.u32(&raw, 0), o.u32(&raw, 4), o.u32(&raw, 8));
        let status = ((a & b) | (a & c) | (b & c)) as u16;
        let offset = ((u64::from(raw[19]) << 16) | u64::from(o.u16(&raw, 20))) << self.align;
        let size = o.u16(&raw, 22);
        // A free header has no text yet; anything else must stay in the unit.
        if status & COND != COND_FREE && offset + u64::from(size) > self.unit_size {
            return Err(invalid("extent text outside its unit"));
        }
        Ok(Head {
            status,
            text: base + offset.min(self.unit_size),
            size,
            next: o.ptr(&raw, 24),
            sup: o.ptr(&raw, 28),
        })
    }

    /// Decode the header `ptr` names; `None` when no unit carries that
    /// logical number.
    fn head(&self, dev: &mut dyn BlockDevice, ptr: Ptr) -> Result<Option<Head>> {
        match self.units.get(usize::from(ptr.unit)) {
            Some(&unit) if unit != u32::MAX => self
                .head_at(dev, u64::from(unit) * self.unit_size, ptr.index)
                .map(Some),
            _ => Ok(None),
        }
    }

    /// Follow `ptr` to the extent that currently stands for it.
    fn resolve(&self, dev: &mut dyn BlockDevice, mut ptr: Ptr) -> Result<(Ptr, Head)> {
        let mut head = self
            .head(dev, ptr)?
            .ok_or_else(|| invalid("extent pointer to a missing unit"))?;
        for _ in 0..MAX_SUPERSEDES {
            if head.status & NO_SUPER != 0 || head.sup.is_null() {
                return Ok((ptr, head));
            }
            // A replacement that was never written (power loss between
            // clearing the flag and writing the header) leaves the old
            // extent in force.
            match self.head(dev, head.sup) {
                Ok(Some(newer)) if newer.cond() != COND_FREE => {
                    ptr = head.sup;
                    head = newer;
                }
                Ok(_) | Err(Error::InvalidImage(_)) => return Ok((ptr, head)),
                Err(e) => return Err(e),
            }
        }
        Err(invalid("supersede loop"))
    }

    /// Visit the extents of the chain starting at `first`, each resolved
    /// through its supersede chain. The callback returns `false` to stop.
    fn chain(
        &self,
        dev: &mut dyn BlockDevice,
        first: Ptr,
        mut f: impl FnMut(&mut dyn BlockDevice, Ptr, &Head) -> Result<bool>,
    ) -> Result<()> {
        if first.is_null() {
            return Ok(());
        }
        let mut link = first;
        // Brent's cycle detection on the resolved extents, plus a hard cap.
        let (mut mark, mut power, mut steps, mut total) = (None, 1u64, 0u64, 0u64);
        loop {
            let (ptr, head) = self.resolve(dev, link)?;
            if mark == Some(ptr) {
                return Err(invalid("extent chain loop"));
            }
            total += 1;
            if total > self.max_extents {
                return Err(invalid("extent chain longer than the partition"));
            }
            steps += 1;
            if steps == power {
                mark = Some(ptr);
                power = power.saturating_mul(2);
                steps = 0;
            }
            if !f(dev, ptr, &head)? || head.status & NO_NEXT != 0 || head.next.is_null() {
                return Ok(());
            }
            link = head.next;
        }
    }

    /// Parse the directory entry held by extent `head`.
    fn parse_entry(&self, dev: &mut dyn BlockDevice, head: &Head) -> Result<Entry> {
        let o = self.order;
        let mut text = vec![0; usize::from(head.size)];
        dev.read_at(head.text, &mut text)?;
        let fixed = usize::from(o.u16(&text, 0));
        let namelen = usize::from(*text.get(3).unwrap_or(&0));
        let stat = fixed + namelen.next_multiple_of(4);
        if fixed < 8 || stat + 20 > text.len() || usize::from(o.u16(&text, stat)) < 20 {
            return Err(invalid("malformed directory entry"));
        }
        let name = text.get(fixed..fixed + namelen).unwrap_or(&[]);
        let name = name.split(|&b| b == 0).next().unwrap_or(&[]).to_vec();
        Ok(Entry {
            name,
            first: o.ptr(&text, 4),
            mode: o.u16(&text, stat + 2),
            uid: o.u32(&text, stat + 4),
            gid: o.u32(&text, stat + 8),
            mtime: o.u32(&text, stat + 12),
            ctime: o.u32(&text, stat + 16),
        })
    }

    /// Resolve `ptr` and parse it as a directory entry.
    fn entry(&self, dev: &mut dyn BlockDevice, ptr: Ptr) -> Result<(Ptr, Entry)> {
        let (ptr, head) = self.resolve(dev, ptr)?;
        if head.cond() != COND_ALLOC || head.kind() != TYPE_DIR {
            return Err(invalid("pointer does not name a directory entry"));
        }
        Ok((ptr, self.parse_entry(dev, &head)?))
    }

    /// Visit the live entries of the directory whose first child is `first`.
    fn visit_dir(
        &self,
        dev: &mut dyn BlockDevice,
        first: Ptr,
        mut f: impl FnMut(&mut dyn BlockDevice, Ptr, Entry) -> Result<bool>,
    ) -> Result<()> {
        self.chain(dev, first, |dev, ptr, head| {
            // An empty directory points at a zero-sized placeholder, and
            // deleted or foreign extents are not entries.
            if head.size == 0 || head.cond() != COND_ALLOC || head.kind() != TYPE_DIR {
                return Ok(true);
            }
            let entry = self.parse_entry(dev, head)?;
            f(dev, ptr, entry)
        })
    }

    /// Collect the stored bytes of the file whose first extent is `first`.
    fn body(&self, dev: &mut dyn BlockDevice, first: Ptr) -> Result<Body> {
        let mut body = Body {
            runs: Vec::new(),
            len: 0,
        };
        self.chain(dev, first, |_, _, head| {
            if head.size != 0 && head.cond() == COND_ALLOC {
                if matches!(head.kind(), TYPE_DIR | TYPE_SYS) {
                    return Err(invalid("file data in a non-file extent"));
                }
                body.runs.push(Run {
                    start: body.len,
                    dev: head.text,
                    len: head.size,
                });
                body.len += u64::from(head.size);
            }
            Ok(true)
        })?;
        Ok(body)
    }

    /// The stored body of a regular file and, when it is a flashcmp stream
    /// and decompression is on, its block index.
    fn content(
        &self,
        dev: &mut dyn BlockDevice,
        first: Ptr,
    ) -> Result<(Body, Option<flashcmp::Stream>)> {
        let body = self.body(dev, first)?;
        let stream = if self.options.decompress {
            flashcmp::Stream::parse(body.len, &mut |pos, buf| body.read_at(dev, pos, buf))?
        } else {
            None
        };
        Ok((body, stream))
    }

    /// Build the node for `entry`, stored in extent `ptr`. `full` also
    /// counts a directory's subdirectories for its link count.
    fn node(&self, dev: &mut dyn BlockDevice, ptr: Ptr, e: &Entry, full: bool) -> Result<Node> {
        let kind = match e.mode & S_IFMT {
            0o040000 => EntryKind::Dir,
            0o100000 => EntryKind::Regular,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => EntryKind::Unknown,
        };
        let (mut size, mut stored, mut nlink) = (0, 0, 1);
        match kind {
            EntryKind::Regular => {
                let body = self.body(dev, e.first)?;
                stored = body.len;
                size = stored;
                if self.options.decompress {
                    // A damaged stream keeps its stored size here and
                    // fails when it is opened, so its directory still lists.
                    match flashcmp::Stream::parse(stored, &mut |pos, buf| {
                        body.read_at(dev, pos, buf)
                    }) {
                        Ok(Some(stream)) => size = stream.len(),
                        Ok(None) | Err(Error::InvalidImage(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            EntryKind::Symlink => {
                stored = self.body(dev, e.first)?.len;
                size = stored;
            }
            EntryKind::Dir if full => {
                nlink = 2;
                self.visit_dir(dev, e.first, |_, _, child| {
                    if child.mode & S_IFMT == 0o040000 {
                        nlink += 1;
                    }
                    Ok(true)
                })?;
            }
            _ => {}
        }
        Ok(Node {
            attrs: FileAttrs {
                kind,
                mode: e.mode & 0o7777,
                uid: e.uid,
                gid: e.gid,
                size,
                blocks: stored.div_ceil(512),
                nlink,
                // The stat record keeps no access time.
                atime: e.mtime,
                mtime: e.mtime,
                ctime: e.ctime,
                // Nor a device number: special files carry only their mode.
                rdev: 0,
                inode: ptr.id(),
            },
            first: e.first,
        })
    }

    /// Resolve a path; symbolic links are not followed.
    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let (mut ptr, mut entry) = self.entry(dev, self.root)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if entry.mode & S_IFMT != 0o040000 {
                return Err(Error::InvalidArgument(format!(
                    "qnx-efs: not a directory in {path:?}"
                )));
            }
            let mut found = None;
            self.visit_dir(dev, entry.first, |_, p, child| {
                if child.name == part.as_bytes() {
                    found = Some((p, child));
                }
                Ok(found.is_none())
            })?;
            (ptr, entry) = found
                .ok_or_else(|| Error::InvalidArgument(format!("qnx-efs: missing {path:?}")))?;
        }
        self.node(dev, ptr, &entry, true)
    }

    /// List the children of a directory.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("qnx-efs: not a directory".into()));
        }
        let mut entries = Vec::new();
        self.visit_dir(dev, dir.first, |dev, ptr, e| {
            if e.name != b"." && e.name != b".." {
                let a = self.node(dev, ptr, &e, false)?.attrs;
                entries.push(DirEntry {
                    name: String::from_utf8_lossy(&e.name).into_owned(),
                    inode: a.inode,
                    kind: a.kind,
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

    /// Open a seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "qnx-efs: expected a regular file".into(),
            ));
        }
        let (body, stream) = self.content(dev, node.first)?;
        Ok(FileReader {
            dev,
            len: stream.as_ref().map_or(body.len, |s| s.len()),
            body,
            stream,
            pos: 0,
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "qnx-efs: expected a symbolic link".into(),
            ));
        }
        let body = self.body(dev, node.first)?;
        if body.len > MAX_SYMLINK {
            return Err(invalid("symbolic link too long"));
        }
        let mut buf = vec![0; body.len as usize];
        body.read_at(dev, 0, &mut buf)?;
        // The driver stores the terminator, mkefs does not.
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        buf.truncate(end);
        String::from_utf8(buf)
            .map_err(|_| Error::Unsupported("qnx-efs: non-UTF-8 symbolic link".into()))
    }
}

/// A seekable EFS file, inflating flashcmp streams block by block.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    body: Body,
    stream: Option<flashcmp::Stream>,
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
        if n == 0 {
            return Ok(0);
        }
        let (dev, body) = (&mut *self.dev, &self.body);
        let n = match &mut self.stream {
            Some(stream) => stream
                .read(self.pos, &mut buf[..n], &mut |pos, buf| {
                    body.read_at(dev, pos, buf)
                })
                .map_err(io::Error::other)?,
            None => {
                body.read_at(dev, self.pos, &mut buf[..n])
                    .map_err(io::Error::other)?;
                n
            }
        };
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
            io::Error::new(io::ErrorKind::InvalidInput, "qnx-efs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_unit_checksum_matches_the_driver() {
        // Logical-unit records of unit 1, from a devf-ram-written image
        // (little-endian) and from a big-endian mkefs image.
        let le = [0x18, 0, 1, 0, 0, 0, 0, 0];
        assert_eq!(
            logi_md5(Order::Little, &le),
            [0x9022_2335, 0xa34e_9276, 0x0859_4f45, 0x6cb2_ee8e]
        );
        let be = [0, 0x18, 0, 1, 0, 0, 0, 0];
        assert_eq!(
            logi_md5(Order::Big, &be),
            [0x869b_caad, 0x05c8_be49, 0x9bf4_4cab, 0x5471_d4f0]
        );
    }
}
