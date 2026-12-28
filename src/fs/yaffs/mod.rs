//! Read YAFFS1 and YAFFS2 NAND flash images.
//!
//! A YAFFS image is a sequence of *chunks* (NAND pages), each optionally
//! followed by its *spare* (out-of-band) bytes. There is no superblock: every
//! chunk carries *tags* naming the object it belongs to and its position in
//! that object, and the filesystem is whatever a scan of all tags yields.
//!
//! ```text
//! chunk id 0   object header: type, parent, name, mode, owner, times,
//!              size, hard-link target, symlink target, device number,
//!              and extended attributes in the tail of the chunk (YAFFS2)
//! chunk id n   bytes (n-1)*data_size .. of a file
//! ```
//!
//! Tags come in several on-flash forms, all handled here:
//!
//! * YAFFS1 (512-byte chunks): eight packed tag bytes with a 12-bit ECC,
//!   either spread over the 16-byte `yaffs_spare` (with page and block status
//!   bytes, as `mkyaffsimage` and the original driver write them) or packed
//!   into the free bytes of an MTD OOB area. A two-bit serial number picks the
//!   newer of two copies; a cleared page status or `deleted` bit kills a chunk.
//! * YAFFS2: sixteen bytes (sequence number, object id, chunk id, byte
//!   count), optionally followed by a twelve-byte ECC, at some offset of the
//!   spare (0 for `mkyaffs2image`, 2 for the usual 64- and 128-byte MTD
//!   layouts) or *inband*, in the last sixteen bytes of the chunk itself.
//!   Blocks are replayed newest sequence number first, so the first copy seen
//!   of anything is the live one; object headers may carry their type, parent
//!   and size in the tags ("extra header info"), and shrink headers stop
//!   chunks older than a truncation from reappearing. Checkpoint and summary
//!   chunks are skipped: both only cache what the scan recomputes.
//!
//! All fields are in the byte order of the machine that wrote them, so both
//! orders occur; tags and object headers are detected independently because
//! `mkyaffs2image convert` swaps only the headers.
//!
//! The geometry is not recorded anywhere. [`Yaffs::open`] finds it by trying
//! the common chunk and spare sizes, tag placements and byte orders against
//! the first used chunks; [`Yaffs::open_with`] takes any part of it from
//! [`Options`]. The scan follows the Linux driver: deleted and unlinked
//! objects disappear, objects without a usable parent end up in `lost+found`,
//! hard links resolve to the object they name.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, StatFs, XattrPair};
use crate::{Error, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Yaffs, "yaffs", xattrs);

const OBJ_ROOT: u32 = 1;
const OBJ_LOST_FOUND: u32 = 2;
const OBJ_UNLINKED: u32 = 3;
const OBJ_DELETED: u32 = 4;
const OBJ_SUMMARY: u32 = 0x10;
const OBJ_CHECKPOINT: u32 = 0x20;
const SEQ_CHECKPOINT: u32 = 0x21;
const SEQ_LOWEST: u32 = 0x1000;
const SEQ_HIGHEST: u32 = 0xefff_ff00;
const MAX_OBJECT_ID: u32 = 0x3_ffff;
const MAX_CHUNK_ID: u32 = 0x0fff_ffff;

const EXTRA_HEADER_INFO: u32 = 0x8000_0000;
const EXTRA_OBJECT_ID_MASK: u32 = 0x0fff_ffff;

const TYPE_FILE: u32 = 1;
const TYPE_SYMLINK: u32 = 2;
const TYPE_DIR: u32 = 3;
const TYPE_HARDLINK: u32 = 4;
const TYPE_SPECIAL: u32 = 5;

/// Size of `struct yaffs_obj_hdr`; extended attributes follow it.
const HEADER_SIZE: usize = 512;
/// Shortest chunk prefix that still holds every field up to the device number.
const HEADER_MIN: usize = 464;
const NAME_OFFSET: usize = 10;
const NAME_FIELD: usize = 256;
const ALIAS_OFFSET: usize = 300;
const ALIAS_FIELD: usize = 160;
const NAME_MAX: u32 = 255;

/// Packed YAFFS2 tags without and with their ECC.
const TAGS2: u32 = 16;
const TAGS2_ECC: u32 = 28;
/// Packed YAFFS1 tags.
const TAGS1: u32 = 8;
const SPARE1: u32 = 16;

const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
const S_IFCHR: u32 = 0o020000;
const S_IFIFO: u32 = 0o010000;
/// Modes the Linux driver gives the two directories it makes up.
const ROOT_MODE: u16 = 0o755;
const LOST_FOUND_MODE: u16 = 0o700;

/// Chunk and spare sizes tried by auto-detection.
const CHUNK_SIZES: [u32; 6] = [512, 1024, 2048, 4096, 8192, 16384];
const SPARE_SIZES: [u32; 17] = [
    0, 16, 28, 32, 64, 128, 218, 224, 256, 400, 436, 448, 512, 640, 744, 1024, 1280,
];
/// Limits on explicitly given geometry.
const MAX_CHUNK: u32 = 1 << 20;
const MAX_SPARE: u32 = 1 << 16;
/// Bytes examined after the first used chunk by `probe` and by `open`.
const PROBE_WINDOW: u64 = 256 << 10;
const OPEN_WINDOW: u64 = 1 << 20;
/// How far `probe` looks for the first used chunk.
const PROBE_SEARCH: u64 = 4 << 20;
/// Bytes read per device request while scanning.
const SCAN_BATCH: u64 = 1 << 20;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("yaffs: {reason}"))
}

fn bad_arg(reason: &str) -> Error {
    Error::InvalidArgument(format!("yaffs: {reason}"))
}

/// Byte order of the tags (object headers are recognised one by one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

/// Where and in which form the tags of a chunk are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagLayout {
    /// YAFFS1 tags spread over the 16-byte `yaffs_spare` structure, with
    /// page and block status bytes (`mkyaffsimage`, the original driver).
    Yaffs1Spare,
    /// YAFFS1 packed tags in eight consecutive spare bytes starting at
    /// `offset` (8 for the 16-byte MTD layout).
    Yaffs1Packed { offset: u32 },
    /// YAFFS2 packed tags starting at `offset` of the spare: 0 as written
    /// by `mkyaffs2image`, 2 for the 64- and 128-byte MTD layouts.
    Yaffs2 { offset: u32 },
    /// YAFFS2 tags in the last sixteen bytes of the chunk; the spare, if
    /// the image has one, is not used.
    Yaffs2Inband,
}

impl TagLayout {
    fn is_yaffs2(self) -> bool {
        matches!(self, TagLayout::Yaffs2 { .. } | TagLayout::Yaffs2Inband)
    }
}

/// What the image cannot say about itself. Every field left `None` is
/// detected.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Bytes per chunk (NAND page), without the spare.
    pub chunk_size: Option<u32>,
    /// Spare (OOB) bytes stored after each chunk; 0 for none.
    pub spare_size: Option<u32>,
    /// Form and position of the tags.
    pub layout: Option<TagLayout>,
    /// Byte order of the tags.
    pub byte_order: Option<ByteOrder>,
    /// Whether the tags are inband; `Some(true)` is the same as asking for
    /// [`TagLayout::Yaffs2Inband`].
    pub inband_tags: Option<bool>,
    /// Whether the tags carry an ECC that must match (single-bit errors
    /// are corrected, worse chunks dropped).
    pub tags_ecc: Option<bool>,
    /// File bytes per chunk when it is neither the whole chunk nor, with
    /// inband tags, the chunk less sixteen bytes.
    pub data_size: Option<u32>,
    /// Chunks per erase block. Only with it can bad YAFFS1 blocks and
    /// YAFFS2 chunks whose sequence number differs from their block's be
    /// told apart from live data.
    pub chunks_per_block: Option<u32>,
}

/// The geometry an image was opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    pub chunk_size: u32,
    pub spare_size: u32,
    /// File bytes per chunk.
    pub data_size: u32,
    pub layout: TagLayout,
    pub byte_order: ByteOrder,
    pub tags_ecc: bool,
}

/// Geometry while it is being worked out.
#[derive(Debug, Clone, Copy)]
struct Geom {
    chunk: u32,
    spare: u32,
    layout: TagLayout,
    be: bool,
    ecc: bool,
}

impl Geom {
    fn record(&self) -> u64 {
        u64::from(self.chunk) + u64::from(self.spare)
    }

    /// Whether the layout leaves room for a tags ECC.
    fn has_ecc_area(&self) -> bool {
        match self.layout {
            TagLayout::Yaffs1Spare | TagLayout::Yaffs1Packed { .. } => true,
            TagLayout::Yaffs2 { offset } => offset
                .checked_add(TAGS2_ECC)
                .is_some_and(|end| end <= self.spare),
            TagLayout::Yaffs2Inband => false,
        }
    }

    /// Whether the tags fit where the layout puts them.
    fn fits(&self) -> bool {
        let within =
            |offset: u32, len: u32| offset.checked_add(len).is_some_and(|end| end <= self.spare);
        match self.layout {
            TagLayout::Yaffs1Spare => self.spare >= SPARE1,
            TagLayout::Yaffs1Packed { offset } => within(offset, TAGS1),
            TagLayout::Yaffs2 { offset } => within(offset, TAGS2),
            TagLayout::Yaffs2Inband => self.chunk >= TAGS2 + HEADER_MIN as u32,
        }
    }
}

fn rd32(buf: &[u8], off: usize, be: bool) -> u32 {
    match buf.get(off..off.saturating_add(4)) {
        Some(&[a, b, c, d]) if be => u32::from_be_bytes([a, b, c, d]),
        Some(&[a, b, c, d]) => u32::from_le_bytes([a, b, c, d]),
        // Past the end reads as erased flash.
        _ => u32::MAX,
    }
}

fn all_ff(buf: &[u8]) -> bool {
    buf.iter().all(|&b| b == 0xff)
}

/// Decoded tags of one used chunk.
#[derive(Debug, Clone, Copy)]
struct Tag {
    obj: u32,
    /// 0 for an object header.
    chunk_id: u32,
    n_bytes: u32,
    /// YAFFS2 sequence number, YAFFS1 serial number.
    seq: u32,
    deleted: bool,
    ecc_ok: bool,
}

enum Slot {
    Erased,
    /// A YAFFS1 chunk deleted through its page status byte.
    Dead,
    Junk,
    Used(Tag),
}

/// The YAFFS1 tags ECC: XOR of the one-based positions of all set bits.
fn tags1_ecc(b: &[u8; 8]) -> u32 {
    let mut ecc = 0;
    for (i, byte) in b.iter().enumerate() {
        for bit in 0..8 {
            if byte >> bit & 1 != 0 {
                ecc ^= (i * 8 + bit + 1) as u32;
            }
        }
    }
    ecc
}

/// Decode eight YAFFS1 tag bytes. The fields are C bit-fields, so a
/// big-endian writer fills each word from its top bit down.
fn decode1(b: &[u8; 8], be: bool, packed: bool, wide: bool) -> Tag {
    let w0 = rd32(b, 0, be);
    let w1 = rd32(b, 4, be);
    let (chunk_id, serial, n, obj, ecc, top) = if be {
        (
            w0 >> 12,
            (w0 >> 10) & 3,
            w0 & 0x3ff,
            w1 >> 14,
            (w1 >> 2) & 0xfff,
            w1 & 3,
        )
    } else {
        (
            w0 & 0xf_ffff,
            (w0 >> 20) & 3,
            w0 >> 22,
            w1 & 0x3_ffff,
            (w1 >> 18) & 0xfff,
            w1 >> 30,
        )
    };
    // The ECC covers the tags with its own field zero.
    let (ecc_mask, deleted_bit) = if be {
        (0xfff << 2, 2)
    } else {
        (0xfff << 18, 1 << 30)
    };
    let check = |w1: u32| {
        let mut z = *b;
        let word = if be {
            w1.to_be_bytes()
        } else {
            w1.to_le_bytes()
        };
        z[4..].copy_from_slice(&word);
        tags1_ecc(&z) == ecc
    };
    // The MTD glue clears the `deleted` bit after computing the ECC.
    let ecc_ok = check(w1 & !ecc_mask) || (packed && check((w1 & !ecc_mask) | deleted_bit));
    let (n_bytes, deleted) = if packed {
        (n, w1 & deleted_bit == 0)
    } else {
        // The two top bits extend the byte count only where it can
        // exceed ten bits; otherwise they are left set.
        (if wide { n | (top << 10) } else { n }, false)
    };
    Tag {
        obj,
        chunk_id,
        n_bytes,
        seq: serial,
        deleted,
        ecc_ok,
    }
}

/// Column parity (bits 2..8) and byte parity (bit 0) of one byte, as the
/// classic 256-byte NAND ECC defines them.
fn column_parity(byte: u8) -> u8 {
    let mut p = 0;
    for bit in 0..8 {
        if byte >> bit & 1 != 0 {
            p ^= 1
                | if bit & 1 == 0 { 0x04 } else { 0x08 }
                | if bit & 2 == 0 { 0x10 } else { 0x20 }
                | if bit & 4 == 0 { 0x40 } else { 0x80 };
        }
    }
    p
}

/// The YAFFS2 tags ECC (`yaffs_ecc_calc_other`).
fn tags2_ecc(data: &[u8]) -> (u8, u32, u32) {
    let (mut col, mut line, mut line_prime) = (0u8, 0u32, 0u32);
    for (i, &byte) in data.iter().enumerate() {
        let p = column_parity(byte);
        col ^= p;
        if p & 1 != 0 {
            line ^= i as u32;
            line_prime ^= !(i as u32);
        }
    }
    ((col >> 2) & 0x3f, line, line_prime)
}

/// Whether the stored ECC matches `tags`, or differs from it in one bit
/// only (an error in the ECC itself).
fn tags2_ecc_ok(tags: &[u8], ecc: &[u8], be: bool) -> bool {
    let (col, line, line_prime) = tags2_ecc(tags);
    let stored_col = ecc.first().copied().unwrap_or(0xff);
    let wrong = u32::from(col ^ stored_col).count_ones()
        + (line ^ rd32(ecc, 4, be)).count_ones()
        + (line_prime ^ rd32(ecc, 8, be)).count_ones();
    wrong <= 1
}

fn decode2(b: &[u8], be: bool) -> Tag {
    let seq = rd32(b, 0, be);
    let mut obj = rd32(b, 4, be);
    let mut chunk_id = rd32(b, 8, be);
    let mut n_bytes = rd32(b, 12, be);
    if chunk_id & EXTRA_HEADER_INFO != 0 {
        // An object header whose tags repeat its type, parent and size.
        // The header itself is always read, so only the fact matters.
        chunk_id = 0;
        n_bytes = 0;
        obj &= EXTRA_OBJECT_ID_MASK;
    }
    Tag {
        obj,
        chunk_id,
        n_bytes,
        seq,
        deleted: false,
        ecc_ok: false,
    }
}

/// Whether tags with these values can occur at all.
fn plausible(g: &Geom, t: &Tag) -> bool {
    if t.obj == 0 || t.obj > MAX_OBJECT_ID || t.chunk_id > MAX_CHUNK_ID {
        return false;
    }
    if g.layout.is_yaffs2() {
        let checkpoint = t.seq == SEQ_CHECKPOINT && t.obj == OBJ_CHECKPOINT;
        if !checkpoint && !(SEQ_LOWEST..SEQ_HIGHEST).contains(&t.seq) {
            return false;
        }
    }
    t.chunk_id == 0 || t.n_bytes <= g.chunk
}

/// Classify one record (chunk plus spare). `repair` corrects single-bit
/// tag errors through the ECC.
fn slot(g: &Geom, rec: &[u8], repair: bool) -> Slot {
    let chunk = g.chunk as usize;
    let spare = rec.get(chunk..).unwrap_or(&[]);
    match g.layout {
        TagLayout::Yaffs1Spare | TagLayout::Yaffs1Packed { .. } => {
            let packed = g.layout != TagLayout::Yaffs1Spare;
            let mut b = if let TagLayout::Yaffs1Packed { offset } = g.layout {
                let off = offset as usize;
                let Some(raw) = spare.get(off..off.saturating_add(TAGS1 as usize)) else {
                    return Slot::Junk;
                };
                let mut b = [0; 8];
                b.copy_from_slice(raw);
                b
            } else {
                let Some(s) = spare.get(..SPARE1 as usize) else {
                    return Slot::Junk;
                };
                if all_ff(s) {
                    return Slot::Erased;
                }
                // Byte 4 is the page status (zeroed to delete the chunk),
                // byte 5 the block status; 8..11 and 13..16 hold data ECC.
                if s[4].count_ones() < 7 {
                    return Slot::Dead;
                }
                [s[0], s[1], s[2], s[3], s[6], s[7], s[11], s[12]]
            };
            if all_ff(&b) {
                // Packed tags of a deleted chunk are all ones but for the
                // cleared `deleted` bit; neither is of any use.
                return Slot::Erased;
            }
            let wide = g.chunk >= 1024;
            let mut tag = decode1(&b, g.be, packed, wide);
            if !tag.ecc_ok && repair {
                for bit in 0..64 {
                    b[bit / 8] ^= 1 << (bit % 8);
                    let fixed = decode1(&b, g.be, packed, wide);
                    b[bit / 8] ^= 1 << (bit % 8);
                    if fixed.ecc_ok {
                        tag = fixed;
                        break;
                    }
                }
            }
            if plausible(g, &tag) {
                Slot::Used(tag)
            } else {
                Slot::Junk
            }
        }
        TagLayout::Yaffs2 { .. } | TagLayout::Yaffs2Inband => {
            let (raw, ecc) = if let TagLayout::Yaffs2 { offset } = g.layout {
                let off = offset as usize;
                let Some(raw) = spare.get(off..off.saturating_add(TAGS2 as usize)) else {
                    return Slot::Junk;
                };
                let ecc = spare.get(off + TAGS2 as usize..off.saturating_add(TAGS2_ECC as usize));
                (raw, ecc)
            } else {
                let Some(raw) = chunk
                    .checked_sub(TAGS2 as usize)
                    .and_then(|start| rec.get(start..chunk))
                else {
                    return Slot::Junk;
                };
                (raw, None)
            };
            if raw.get(..4) == Some(&[0xff; 4]) {
                return Slot::Erased;
            }
            let mut tag = decode2(raw, g.be);
            if let Some(ecc) = ecc {
                tag.ecc_ok = tags2_ecc_ok(raw, ecc, g.be);
                if !tag.ecc_ok && repair {
                    let mut b = [0; TAGS2 as usize];
                    b.copy_from_slice(raw);
                    for bit in 0..b.len() * 8 {
                        b[bit / 8] ^= 1 << (bit % 8);
                        let (col, line, line_prime) = tags2_ecc(&b);
                        if ecc.first() == Some(&col)
                            && rd32(ecc, 4, g.be) == line
                            && rd32(ecc, 8, g.be) == line_prime
                        {
                            tag = decode2(&b, g.be);
                            tag.ecc_ok = true;
                            break;
                        }
                        b[bit / 8] ^= 1 << (bit % 8);
                    }
                }
            }
            if plausible(g, &tag) {
                Slot::Used(tag)
            } else {
                Slot::Junk
            }
        }
    }
}

/// A parsed object header.
#[derive(Debug, Clone)]
struct Header {
    ty: u32,
    parent: u32,
    name: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    atime: i64,
    mtime: i64,
    ctime: i64,
    size: u64,
    equiv: u32,
    alias: Vec<u8>,
    rdev: u32,
    shadows: u32,
    is_shrink: bool,
    /// Byte order this header was written in.
    be: bool,
}

impl Header {
    /// Parse the start of a chunk. The byte order is that in which the
    /// type field is one of the five object types. `inband` selects the
    /// copies of the two fields inband tags would otherwise overwrite.
    fn parse(d: &[u8], inband: bool) -> Option<Header> {
        if d.len() < HEADER_MIN {
            return None;
        }
        let be = match (rd32(d, 0, false), rd32(d, 0, true)) {
            (TYPE_FILE..=TYPE_SPECIAL, _) => false,
            (_, TYPE_FILE..=TYPE_SPECIAL) => true,
            _ => return None,
        };
        // Some writers fill the whole field and leave no terminator.
        let text = |off: usize, len: usize| -> Vec<u8> {
            let field = d.get(off..off + len - 1).unwrap_or(&[]);
            let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
            field[..end].to_vec()
        };
        let name = text(NAME_OFFSET, NAME_FIELD);
        let alias = text(ALIAS_OFFSET, ALIAS_FIELD);
        let u = |off: usize| rd32(d, off, be);
        // The former WinCE fields hold 64-bit times when their high word
        // is not erased; the 32-bit fields are the fallback.
        let time = |short: usize, wide: usize| match u(wide + 4) {
            u32::MAX => i64::from(u(short)),
            high => ((u64::from(high) << 32) | u64::from(u(wide))) as i64,
        };
        let size = match u(496) {
            u32::MAX => u64::from(u(292)),
            high => (u64::from(high) << 32) | u64::from(u(292)),
        };
        let (shadows, is_shrink) = if inband {
            (u(488), u(492))
        } else {
            (u(504), u(508))
        };
        Some(Header {
            ty: u(0),
            parent: u(4),
            name,
            mode: u(268),
            uid: u(272),
            gid: u(276),
            atime: time(280, 472),
            mtime: time(284, 480),
            ctime: time(288, 464),
            size,
            equiv: u(296),
            alias,
            rdev: u(460),
            // A signed field: only positive values name an object.
            shadows: if shadows > i32::MAX as u32 {
                0
            } else {
                shadows
            },
            is_shrink: is_shrink != 0,
            be,
        })
    }

    /// Whether the header is one a YAFFS writer would produce, beyond
    /// merely parsing: used to keep `probe` from claiming arbitrary data.
    fn convincing(&self) -> bool {
        if self.parent > MAX_OBJECT_ID || self.name.len() > NAME_MAX as usize {
            return false;
        }
        let fmt = self.mode & S_IFMT;
        match self.ty {
            TYPE_FILE => fmt == S_IFREG,
            TYPE_DIR => fmt == S_IFDIR,
            TYPE_SYMLINK => fmt == S_IFLNK,
            TYPE_SPECIAL => matches!(fmt, S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK),
            _ => (1..=MAX_OBJECT_ID).contains(&self.equiv),
        }
    }
}

/// How well a candidate geometry explains the sampled records.
#[derive(Debug, Default, Clone, Copy)]
struct Score {
    valid: u32,
    invalid: u32,
    headers: u32,
    ecc_ok: u32,
}

/// Rate `g` against `sample`, which starts at a record boundary with the
/// first used record. `None` when that record does not hold up.
fn rate(g: &Geom, sample: &[u8], need_ecc: bool) -> Option<Score> {
    let mut score = Score::default();
    let inband = g.layout == TagLayout::Yaffs2Inband;
    for (i, rec) in sample.chunks_exact(g.record() as usize).enumerate() {
        let ok = match slot(g, rec, false) {
            // The sample starts with a record that is not blank.
            Slot::Erased if i == 0 => return None,
            Slot::Erased | Slot::Dead => continue,
            Slot::Junk => false,
            Slot::Used(tag) if need_ecc && !tag.ecc_ok => false,
            // Checkpoint and summary chunks prove little either way.
            Slot::Used(tag) if tag.obj == OBJ_CHECKPOINT || tag.obj == OBJ_SUMMARY => continue,
            Slot::Used(tag) => {
                score.ecc_ok += u32::from(tag.ecc_ok);
                if tag.chunk_id != 0 {
                    true
                } else {
                    match Header::parse(rec, inband) {
                        Some(h) => {
                            score.headers += u32::from(h.convincing());
                            true
                        }
                        None => false,
                    }
                }
            }
        };
        if ok {
            score.valid += 1;
        } else if i == 0 {
            return None;
        } else {
            score.invalid += 1;
        }
    }
    (score.valid > 0).then_some(score)
}

/// Candidate geometries allowed by `opts`, most common first.
fn candidates(opts: &Options) -> Result<Vec<Geom>> {
    let chunks: Vec<u32> = match opts.chunk_size {
        Some(c) if !(HEADER_MIN as u32..=MAX_CHUNK).contains(&c) => {
            return Err(bad_arg("unsupported chunk size"));
        }
        Some(c) => vec![c],
        None => CHUNK_SIZES.to_vec(),
    };
    let spares: Vec<u32> = match opts.spare_size {
        Some(s) if s > MAX_SPARE => return Err(bad_arg("unsupported spare size")),
        Some(s) => vec![s],
        None => SPARE_SIZES.to_vec(),
    };
    if let (Some(inband), Some(layout)) = (opts.inband_tags, opts.layout)
        && inband != (layout == TagLayout::Yaffs2Inband)
    {
        return Err(bad_arg("tag layout contradicts inband_tags"));
    }
    let orders: &[bool] = match opts.byte_order {
        Some(ByteOrder::Little) => &[false],
        Some(ByteOrder::Big) => &[true],
        None => &[false, true],
    };
    let mut out = Vec::new();
    for &chunk in &chunks {
        for &spare in &spares {
            let mut layouts = Vec::new();
            match opts.layout {
                Some(layout) => layouts.push(layout),
                None if opts.inband_tags == Some(true) => layouts.push(TagLayout::Yaffs2Inband),
                None => {
                    // The usual placements first, then every other offset.
                    for offset in [0, 2] {
                        layouts.push(TagLayout::Yaffs2 { offset });
                    }
                    if opts.inband_tags.is_none() {
                        layouts.push(TagLayout::Yaffs2Inband);
                    }
                    // YAFFS1 exists for small pages only; other sizes
                    // have to be asked for.
                    if chunk == 512 || opts.chunk_size.is_some() {
                        layouts.push(TagLayout::Yaffs1Spare);
                        layouts.push(TagLayout::Yaffs1Packed { offset: 8 });
                        layouts.push(TagLayout::Yaffs1Packed { offset: 0 });
                    }
                    for offset in (1..=spare.saturating_sub(TAGS2)).filter(|&o| o != 2) {
                        layouts.push(TagLayout::Yaffs2 { offset });
                    }
                }
            }
            for layout in layouts {
                for &be in orders {
                    let g = Geom {
                        chunk,
                        spare,
                        layout,
                        be,
                        ecc: false,
                    };
                    if g.fits() {
                        out.push(g);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        return Err(bad_arg("the tags do not fit the given geometry"));
    }
    Ok(out)
}

/// Offset of the first byte that is not erased flash, within `limit`.
fn first_used(dev: &mut dyn BlockDevice, limit: u64) -> Result<Option<u64>> {
    let total = dev.total_size().min(limit);
    let mut buf = vec![0; (64 << 10).min(total) as usize];
    let mut pos = 0;
    while pos < total {
        let n = (total - pos).min(buf.len() as u64) as usize;
        dev.read_at(pos, &mut buf[..n])?;
        if let Some(i) = buf[..n].iter().position(|&b| b != 0xff) {
            return Ok(Some(pos + i as u64));
        }
        pos += n as u64;
    }
    Ok(None)
}

/// Find the geometry that explains the chunks around the first used one.
/// `strict` is the `probe` standard: next to nothing unexplained and at
/// least one convincing object header.
fn detect(
    dev: &mut dyn BlockDevice,
    opts: &Options,
    cands: &[Geom],
    first: u64,
    window: u64,
    strict: bool,
) -> Result<Option<Geom>> {
    let total = dev.total_size();
    let longest = cands.iter().map(Geom::record).max().unwrap_or(0);
    // Every candidate's record holding `first` starts inside the buffer.
    let base = first.saturating_sub(longest);
    let len = (total - base).min(longest.saturating_mul(2).saturating_add(window));
    let mut buf = vec![0; len as usize];
    dev.read_at(base, &mut buf)?;
    let mut best: Option<(Geom, (u32, u32, bool))> = None;
    for g in cands {
        let mut g = *g;
        let rec = g.record();
        let start = (first / rec * rec - base) as usize;
        // The same stretch of the image for every candidate, so that the
        // counts compare.
        let end = start
            .saturating_add(window.max(rec) as usize)
            .min(buf.len());
        let Some(sample) = buf.get(start..end) else {
            continue;
        };
        // YAFFS1 tags always carry their ECC: insist on it unless told not to.
        let need_ecc = match opts.tags_ecc {
            Some(need) => need && g.has_ecc_area(),
            None => !g.layout.is_yaffs2(),
        };
        let Some(score) = rate(&g, sample, need_ecc) else {
            continue;
        };
        let accepted = if strict {
            score.headers > 0 && score.invalid <= score.valid / 16
        } else {
            score.invalid <= score.valid / 4
        };
        if !accepted {
            continue;
        }
        g.ecc = match opts.tags_ecc {
            Some(ecc) => ecc && g.has_ecc_area(),
            None => g.has_ecc_area() && score.ecc_ok * 2 > score.valid,
        };
        // More explained records win; then more evidence that they are
        // what they seem; then a size the image is a multiple of; then the
        // earlier (more common) candidate.
        let key = (
            score.valid,
            score.headers + score.ecc_ok,
            total.is_multiple_of(rec),
        );
        if best.as_ref().is_none_or(|(_, k)| key > *k) {
            best = Some((g, key));
        }
    }
    Ok(best.map(|(g, _)| g))
}

/// Whether the device looks like a YAFFS1 or YAFFS2 image.
///
/// There is no magic number: the chunks following the first used one must
/// all carry sane tags under one of the usual geometries, and at least one
/// of them must be a well-formed object header.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < HEADER_MIN as u64 {
        return Ok(false);
    }
    let Some(first) = first_used(dev, PROBE_SEARCH)? else {
        return Ok(false);
    };
    let opts = Options::default();
    let cands = candidates(&opts)?;
    Ok(detect(dev, &opts, &cands, first, PROBE_WINDOW, true)?.is_some())
}

/// Open a YAFFS image; see [`Yaffs::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Yaffs> {
    Yaffs::open(dev)
}

/// Tags of one live chunk, as collected by the scan.
struct Entry {
    rec: u32,
    obj: u32,
    chunk_id: u32,
    n_bytes: u32,
    seq: u32,
    /// YAFFS1 packed tags with the `deleted` bit clear.
    deleted: bool,
}

struct Scan {
    entries: Vec<Entry>,
    records: u64,
    erased: u64,
    /// Largest byte count of a data chunk.
    max_n: u32,
}

fn scan(dev: &mut dyn BlockDevice, g: &Geom, cpb: Option<u32>) -> Result<Scan> {
    let rec = g.record();
    let records = dev.total_size() / rec;
    if records > u64::from(u32::MAX) {
        return Err(invalid("too many chunks"));
    }
    let yaffs2 = g.layout.is_yaffs2();
    let spare1 = g.layout == TagLayout::Yaffs1Spare;
    let per_batch = (SCAN_BATCH / rec).max(1);
    let mut buf = vec![0; (per_batch.min(records.max(1)) * rec) as usize];
    let mut out = Scan {
        entries: Vec::new(),
        records,
        erased: 0,
        max_n: 0,
    };
    // With a known block size: the sequence number of each YAFFS2 block
    // (that of its first chunk), or whether a YAFFS1 block is marked bad
    // in one of its first two chunks.
    let mut block_seq: Vec<Option<u32>> = Vec::new();
    let mut block_bad: Vec<bool> = Vec::new();
    let mut done = 0;
    while done < records {
        let n = (records - done).min(per_batch);
        let bytes = &mut buf[..(n * rec) as usize];
        dev.read_at(done * rec, bytes)?;
        for (i, record) in bytes.chunks_exact(rec as usize).enumerate() {
            let index = done + i as u64;
            let in_block = cpb.map(|cpb| index % u64::from(cpb));
            let found = slot(g, record, g.ecc);
            if let Some(in_block) = in_block {
                if yaffs2 && in_block == 0 {
                    block_seq.push(match &found {
                        Slot::Used(tag) => Some(tag.seq),
                        _ => None,
                    });
                }
                if spare1 {
                    if in_block == 0 {
                        block_bad.push(false);
                    }
                    let status = record.get(g.chunk as usize + 5).copied().unwrap_or(0xff);
                    if in_block < 2
                        && status.count_ones() < 7
                        && let Some(bad) = block_bad.last_mut()
                    {
                        *bad = true;
                    }
                }
            }
            let tag = match found {
                Slot::Erased => {
                    out.erased += 1;
                    continue;
                }
                Slot::Junk | Slot::Dead => continue,
                Slot::Used(tag) => tag,
            };
            if (g.ecc && !tag.ecc_ok)
                || (yaffs2 && (tag.seq == SEQ_CHECKPOINT || tag.obj == OBJ_SUMMARY))
            {
                continue;
            }
            if tag.chunk_id != 0 {
                out.max_n = out.max_n.max(tag.n_bytes);
            }
            out.entries.push(Entry {
                rec: index as u32,
                obj: tag.obj,
                chunk_id: tag.chunk_id,
                n_bytes: tag.n_bytes,
                seq: tag.seq,
                deleted: tag.deleted,
            });
        }
        done += n;
    }
    // A chunk deleted through MTD keeps nothing but the cleared bit and
    // never decodes. Tags that are intact with the bit clear mean deleted
    // too, unless every chunk has it that way: yaffs2utils writes all of
    // its YAFFS1 chunks so, and an image without a single live chunk says
    // nothing.
    if out.entries.iter().any(|e| !e.deleted) {
        out.entries.retain(|e| !e.deleted);
    }
    if let Some(cpb) = cpb {
        let block = |e: &Entry| (u64::from(e.rec) / u64::from(cpb)) as usize;
        if yaffs2 {
            out.entries
                .retain(|e| block_seq.get(block(e)).copied().flatten() == Some(e.seq));
        } else if spare1 {
            out.entries
                .retain(|e| !block_bad.get(block(e)).copied().unwrap_or(false));
        }
    }
    Ok(out)
}

/// An object while the scan results are replayed.
struct RawObj {
    /// One of the `TYPE_*` values.
    ty: u32,
    /// A header has been accepted (or the object is beyond saving).
    valid: bool,
    header: Option<Header>,
    header_rec: u32,
    /// YAFFS1 serial number of the accepted header.
    serial: u32,
    /// Chunk id to (record, serial).
    chunks: BTreeMap<u32, (u32, u32)>,
    /// Chunks at or past this offset were cut off by a newer truncation.
    shrink: u64,
    /// Extent of the data seen.
    stored: u64,
    size: u64,
    /// Replaced by a rename over it.
    shadowed: bool,
}

impl RawObj {
    fn new(ty: u32) -> Self {
        Self {
            ty,
            valid: false,
            header: None,
            header_rec: 0,
            serial: 0,
            chunks: BTreeMap::new(),
            shrink: u64::MAX,
            stored: 0,
            size: 0,
            shadowed: false,
        }
    }

    /// Become an object of another type, as the driver does when a header
    /// disagrees with what earlier chunks implied.
    fn retype(&mut self, ty: u32) {
        if self.ty != ty {
            self.ty = ty;
            self.chunks.clear();
            self.stored = 0;
            self.size = 0;
        }
    }
}

/// One live object.
struct Node {
    name: Vec<u8>,
    parent: u32,
    kind: EntryKind,
    mode: u16,
    uid: u32,
    gid: u32,
    atime: i64,
    mtime: i64,
    ctime: i64,
    rdev: u32,
    size: u64,
    alias: Vec<u8>,
    /// Hard links: the object this one stands for.
    link_to: Option<u32>,
    nlink: u32,
    /// Record of the object header and its byte order.
    header: Option<(u32, bool)>,
    /// Chunk id to record.
    chunks: BTreeMap<u32, u32>,
}

impl Node {
    fn directory(name: &[u8], parent: u32, mode: u16) -> Self {
        Self {
            name: name.to_vec(),
            parent,
            kind: EntryKind::Dir,
            mode,
            uid: 0,
            gid: 0,
            atime: 0,
            mtime: 0,
            ctime: 0,
            rdev: 0,
            size: 0,
            alias: Vec::new(),
            link_to: None,
            nlink: 1,
            header: None,
            chunks: BTreeMap::new(),
        }
    }
}

/// The result of resolving a path: the object behind it (hard links
/// followed) and its attributes.
pub struct Found {
    id: u32,
    pub attrs: FileAttrs,
}

/// An opened YAFFS image.
pub struct Yaffs {
    geom: Geom,
    data: u32,
    records: u64,
    erased: u64,
    nodes: HashMap<u32, Node>,
    /// Directory id to its entries, sorted by name.
    children: HashMap<u32, Vec<u32>>,
}

impl Yaffs {
    /// Open an image, detecting chunk size, spare size, tag layout and
    /// byte order from its first used chunks.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open an image with some or all of the geometry given. What is
    /// left out is detected among the candidates the rest allows. A
    /// geometry given in full (chunk size, spare size, layout and byte
    /// order) is not second-guessed: the image is scanned as described,
    /// and only an image without a single valid chunk is refused.
    pub fn open_with(dev: &mut dyn BlockDevice, opts: Options) -> Result<Self> {
        if opts.chunks_per_block == Some(0) {
            return Err(bad_arg("chunks_per_block is zero"));
        }
        let cands = candidates(&opts)?;
        let first = first_used(dev, u64::MAX)?;
        let geom = match (first, cands.as_slice()) {
            // A geometry given in full is taken at its word, so that a
            // damaged image can still be read; detection only settles
            // whether the tags have a working ECC. Erased flash is then an
            // empty filesystem.
            (_, [only]) => {
                let rated = match first {
                    Some(first) => detect(dev, &opts, &cands, first, OPEN_WINDOW, false)?,
                    None => None,
                };
                rated.unwrap_or(Geom {
                    ecc: opts.tags_ecc == Some(true) && only.has_ecc_area(),
                    ..*only
                })
            }
            (Some(first), _) => detect(dev, &opts, &cands, first, OPEN_WINDOW, false)?
                .ok_or_else(|| invalid("no known chunk geometry fits the image"))?,
            (None, _) => return Err(invalid("the image holds no chunks")),
        };
        let found = scan(dev, &geom, opts.chunks_per_block)?;
        if first.is_some() && found.entries.is_empty() {
            return Err(invalid("no chunk carries valid tags"));
        }
        let data = match (geom.layout, opts.data_size) {
            (_, Some(d)) if d < HEADER_MIN as u32 || d > geom.chunk => {
                return Err(bad_arg("data_size does not fit the chunk"));
            }
            (_, Some(d)) => d,
            (TagLayout::Yaffs2Inband, None) => geom.chunk - TAGS2,
            // Recent YAFFS keeps the last sixteen bytes of every chunk free
            // even with the tags in the spare: then no chunk is fuller.
            (TagLayout::Yaffs2 { .. }, None)
                if found.max_n == geom.chunk - TAGS2
                    && geom.chunk - TAGS2 >= HEADER_SIZE as u32 =>
            {
                geom.chunk - TAGS2
            }
            _ => geom.chunk,
        };
        let mut fs = Self {
            geom,
            data,
            records: found.records,
            erased: found.erased,
            nodes: HashMap::new(),
            children: HashMap::new(),
        };
        let raw = if geom.layout.is_yaffs2() {
            fs.replay2(dev, found.entries)?
        } else {
            fs.replay1(dev, found.entries)?
        };
        fs.build(raw);
        Ok(fs)
    }

    /// The geometry the image was opened with.
    pub fn geometry(&self) -> Geometry {
        Geometry {
            chunk_size: self.geom.chunk,
            spare_size: self.geom.spare,
            data_size: self.data,
            layout: self.geom.layout,
            byte_order: if self.geom.be {
                ByteOrder::Big
            } else {
                ByteOrder::Little
            },
            tags_ecc: self.geom.ecc,
        }
    }

    /// 1 for YAFFS1, 2 for YAFFS2.
    pub fn version(&self) -> u8 {
        if self.geom.layout.is_yaffs2() { 2 } else { 1 }
    }

    fn stats(&self) -> StatFs {
        StatFs {
            block_size: self.data,
            blocks: self.records,
            blocks_free: self.erased,
            blocks_avail: self.erased,
            inodes: self.nodes.len() as u64,
            inodes_free: 0,
            name_max: NAME_MAX,
        }
    }

    fn read_header(&self, dev: &mut dyn BlockDevice, rec: u32) -> Result<Option<Header>> {
        let mut buf = [0; HEADER_SIZE];
        let len = HEADER_SIZE.min(self.data as usize);
        dev.read_at(u64::from(rec) * self.geom.record(), &mut buf[..len])?;
        Ok(Header::parse(
            &buf[..len],
            self.geom.layout == TagLayout::Yaffs2Inband,
        ))
    }

    fn base_objects() -> HashMap<u32, RawObj> {
        let mut objs = HashMap::new();
        for id in [OBJ_ROOT, OBJ_LOST_FOUND, OBJ_UNLINKED, OBJ_DELETED] {
            objs.insert(id, RawObj::new(TYPE_DIR));
        }
        objs
    }

    /// Replay a YAFFS2 scan: newest block first, and within a block the
    /// last chunk first, so that whatever is seen first is current.
    fn replay2(
        &self,
        dev: &mut dyn BlockDevice,
        mut entries: Vec<Entry>,
    ) -> Result<HashMap<u32, RawObj>> {
        entries.sort_unstable_by_key(|e| std::cmp::Reverse((e.seq, e.rec)));
        let data = u64::from(self.data);
        let mut objs = Self::base_objects();
        for e in entries {
            if e.chunk_id != 0 {
                if e.n_bytes > self.data {
                    continue;
                }
                let o = objs.entry(e.obj).or_insert_with(|| RawObj::new(TYPE_FILE));
                let base = u64::from(e.chunk_id - 1) * data;
                if o.ty == TYPE_FILE && base < o.shrink {
                    o.chunks.entry(e.chunk_id).or_insert((e.rec, 0));
                    let end = base + u64::from(e.n_bytes);
                    if !o.valid && o.stored < end {
                        o.stored = end;
                        o.size = end;
                    }
                }
                continue;
            }
            if matches!(e.obj, OBJ_UNLINKED | OBJ_DELETED) {
                continue;
            }
            let Some(h) = self.read_header(dev, e.rec)? else {
                continue;
            };
            let o = objs.entry(e.obj).or_insert_with(|| RawObj::new(h.ty));
            if o.valid {
                // An older header: all it can still say is that the file
                // was once shorter, or gone.
                if o.ty == TYPE_FILE && h.ty == TYPE_FILE {
                    let gone = matches!(h.parent, OBJ_UNLINKED | OBJ_DELETED);
                    let size = if gone { 0 } else { h.size };
                    if (gone || h.is_shrink) && o.shrink > size {
                        o.shrink = size;
                    }
                }
                continue;
            }
            o.valid = true;
            o.header_rec = e.rec;
            if matches!(e.obj, OBJ_ROOT | OBJ_LOST_FOUND) {
                // Only the attributes of the two fixed directories count.
                o.header = Some(h);
                continue;
            }
            o.retype(h.ty);
            if h.ty == TYPE_FILE {
                if o.stored < h.size {
                    o.stored = h.size;
                    o.size = h.size;
                }
                o.shrink = o.shrink.min(h.size);
            }
            let (parent, shadows) = (h.parent, h.shadows);
            o.header = Some(h);
            objs.entry(parent).or_insert_with(|| RawObj::new(TYPE_DIR));
            if shadows != 0 {
                // The object this one was renamed over: unless newer
                // chunks of it exist, everything older is dead.
                objs.entry(shadows).or_insert_with(|| {
                    let mut dead = RawObj::new(TYPE_FILE);
                    dead.valid = true;
                    dead.shadowed = true;
                    dead.shrink = 0;
                    dead
                });
            }
        }
        Ok(objs)
    }

    /// Replay a YAFFS1 scan: in flash order, the serial number deciding
    /// between two copies of the same chunk.
    fn replay1(
        &self,
        dev: &mut dyn BlockDevice,
        entries: Vec<Entry>,
    ) -> Result<HashMap<u32, RawObj>> {
        let data = u64::from(self.data);
        let mut objs = Self::base_objects();
        let mut shadowed = Vec::new();
        // The newer copy carries the serial number following the older one.
        let newer = |old: u32, new: u32| (old + 1) & 3 == new;
        for e in entries {
            if e.chunk_id != 0 {
                if e.n_bytes > self.data {
                    continue;
                }
                let o = objs.entry(e.obj).or_insert_with(|| RawObj::new(TYPE_FILE));
                if o.ty != TYPE_FILE {
                    continue;
                }
                match o.chunks.get(&e.chunk_id) {
                    Some(&(_, old)) if !newer(old, e.seq) => {}
                    _ => {
                        o.chunks.insert(e.chunk_id, (e.rec, e.seq));
                    }
                }
                // The driver takes the size of a YAFFS1 file from the
                // extent of its data, not from the header.
                let end = u64::from(e.chunk_id - 1) * data + u64::from(e.n_bytes);
                if o.stored < end {
                    o.stored = end;
                    o.size = end;
                }
                continue;
            }
            if matches!(e.obj, OBJ_UNLINKED | OBJ_DELETED) {
                continue;
            }
            let Some(h) = self.read_header(dev, e.rec)? else {
                continue;
            };
            if h.shadows != 0 {
                shadowed.push(h.shadows);
            }
            let o = objs.entry(e.obj).or_insert_with(|| RawObj::new(h.ty));
            if o.valid && !newer(o.serial, e.seq) {
                continue;
            }
            o.valid = true;
            o.header_rec = e.rec;
            o.serial = e.seq;
            if !matches!(e.obj, OBJ_ROOT | OBJ_LOST_FOUND) {
                if h.ty != TYPE_FILE {
                    o.retype(h.ty);
                }
                o.ty = h.ty;
                let parent = h.parent;
                o.header = Some(h);
                objs.entry(parent).or_insert_with(|| RawObj::new(TYPE_DIR));
            } else {
                o.header = Some(h);
            }
        }
        for id in shadowed {
            if !matches!(id, OBJ_ROOT..=OBJ_DELETED) {
                objs.remove(&id);
            }
        }
        Ok(objs)
    }

    /// Turn the replayed objects into the directory tree.
    fn build(&mut self, raw: HashMap<u32, RawObj>) {
        let dir_size = u64::from(self.data);
        let mut nodes: HashMap<u32, Node> = HashMap::new();
        for (id, o) in raw {
            if o.shadowed || matches!(id, 0 | OBJ_UNLINKED | OBJ_DELETED) {
                continue;
            }
            let fixed = matches!(id, OBJ_ROOT | OBJ_LOST_FOUND);
            let mut node = match (&o.header, o.ty) {
                (Some(h), _) => {
                    if !fixed && matches!(h.parent, OBJ_UNLINKED | OBJ_DELETED) {
                        continue;
                    }
                    let fmt = h.mode & S_IFMT;
                    let kind = match o.ty {
                        _ if fixed => EntryKind::Dir,
                        TYPE_FILE => EntryKind::Regular,
                        TYPE_DIR => EntryKind::Dir,
                        TYPE_SYMLINK => EntryKind::Symlink,
                        // Replaced by the kind of the target below.
                        TYPE_HARDLINK => EntryKind::Unknown,
                        _ => match fmt {
                            S_IFCHR => EntryKind::Char,
                            S_IFBLK => EntryKind::Block,
                            S_IFIFO => EntryKind::Fifo,
                            S_IFSOCK => EntryKind::Socket,
                            _ => EntryKind::Unknown,
                        },
                    };
                    Node {
                        name: h.name.clone(),
                        parent: h.parent,
                        kind,
                        mode: (h.mode & 0o7777) as u16,
                        uid: h.uid,
                        gid: h.gid,
                        atime: h.atime,
                        mtime: h.mtime,
                        ctime: h.ctime,
                        rdev: if matches!(kind, EntryKind::Char | EntryKind::Block) {
                            h.rdev
                        } else {
                            0
                        },
                        size: match kind {
                            EntryKind::Regular => o.size,
                            EntryKind::Symlink => h.alias.len() as u64,
                            _ => dir_size,
                        },
                        alias: if kind == EntryKind::Symlink {
                            h.alias.clone()
                        } else {
                            Vec::new()
                        },
                        link_to: (o.ty == TYPE_HARDLINK && !fixed).then_some(h.equiv),
                        nlink: 1,
                        header: Some((o.header_rec, h.be)),
                        chunks: BTreeMap::new(),
                    }
                }
                // Only ever named as a parent: a directory without a name.
                // The root and lost+found without a header of their own.
                (None, _) if fixed => continue,
                (None, TYPE_DIR) => Node::directory(b"", OBJ_LOST_FOUND, 0),
                // Data without a header.
                (None, TYPE_FILE) if !o.chunks.is_empty() => {
                    let mut n = Node::directory(b"", OBJ_LOST_FOUND, 0);
                    n.kind = EntryKind::Regular;
                    n.size = o.size;
                    n
                }
                _ => continue,
            };
            if node.kind == EntryKind::Dir {
                node.size = dir_size;
            }
            if node.kind == EntryKind::Regular {
                node.chunks = o.chunks.iter().map(|(&id, &(rec, _))| (id, rec)).collect();
            }
            if node.name.is_empty() && !fixed {
                // What the driver calls an object without a name.
                node.name = format!("obj{id}").into_bytes();
            }
            nodes.insert(id, node);
        }
        let root = nodes
            .entry(OBJ_ROOT)
            .or_insert_with(|| Node::directory(b"", OBJ_ROOT, ROOT_MODE));
        root.name.clear();
        root.parent = OBJ_ROOT;
        root.size = dir_size;
        let lost = nodes
            .entry(OBJ_LOST_FOUND)
            .or_insert_with(|| Node::directory(b"lost+found", OBJ_ROOT, LOST_FOUND_MODE));
        lost.name = b"lost+found".to_vec();
        lost.parent = OBJ_ROOT;
        lost.size = dir_size;

        // Whatever does not hang off a directory goes to lost+found.
        let mut ids: Vec<u32> = nodes.keys().copied().collect();
        ids.sort_unstable();
        for &id in &ids {
            if id == OBJ_ROOT {
                continue;
            }
            let parent = nodes.get(&id).map_or(OBJ_LOST_FOUND, |n| n.parent);
            let usable = parent != id
                && nodes
                    .get(&parent)
                    .is_some_and(|p| p.kind == EntryKind::Dir && p.link_to.is_none());
            if !usable && let Some(n) = nodes.get_mut(&id) {
                n.parent = OBJ_LOST_FOUND;
            }
        }
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for &id in &ids {
            if id != OBJ_ROOT
                && let Some(n) = nodes.get(&id)
            {
                children.entry(n.parent).or_default().push(id);
            }
        }
        // So do directories that only contain each other.
        fn mark(children: &HashMap<u32, Vec<u32>>, reached: &mut HashSet<u32>, from: u32) {
            let mut stack = vec![from];
            while let Some(id) = stack.pop() {
                if reached.insert(id)
                    && let Some(kids) = children.get(&id)
                {
                    stack.extend(kids);
                }
            }
        }
        let mut reached = HashSet::new();
        mark(&children, &mut reached, OBJ_ROOT);
        for &id in &ids {
            if reached.contains(&id) {
                continue;
            }
            if let Some(n) = nodes.get_mut(&id) {
                if let Some(kids) = children.get_mut(&n.parent) {
                    kids.retain(|&k| k != id);
                }
                n.parent = OBJ_LOST_FOUND;
                children.entry(OBJ_LOST_FOUND).or_default().push(id);
            }
            mark(&children, &mut reached, id);
        }

        // Hard links take the kind of, and are counted on, their target.
        let mut links: HashMap<u32, u32> = HashMap::new();
        for &id in &ids {
            let Some(target) = nodes.get(&id).and_then(|n| n.link_to) else {
                continue;
            };
            let kind = nodes
                .get(&target)
                .filter(|t| t.link_to.is_none() && t.kind != EntryKind::Dir)
                .map(|t| t.kind);
            if let Some(kind) = kind {
                *links.entry(target).or_default() += 1;
                if let Some(n) = nodes.get_mut(&id) {
                    n.kind = kind;
                }
            }
        }
        for (id, count) in links {
            if let Some(n) = nodes.get_mut(&id) {
                n.nlink = n.nlink.saturating_add(count);
            }
        }
        for kids in children.values_mut() {
            kids.sort_by(|a, b| {
                let name = |id: &u32| nodes.get(id).map(|n| n.name.as_slice());
                name(a).cmp(&name(b)).then(a.cmp(b))
            });
        }
        self.nodes = nodes;
        self.children = children;
    }

    /// Follow a hard link to the object it stands for.
    fn resolve(&self, id: u32) -> Result<(u32, &Node)> {
        let node = self
            .nodes
            .get(&id)
            .ok_or_else(|| invalid("dangling object reference"))?;
        match node.link_to {
            None => Ok((id, node)),
            Some(target) => match self.nodes.get(&target) {
                Some(t) if t.link_to.is_none() && t.kind != EntryKind::Dir => Ok((target, t)),
                _ => Err(invalid("hard link to a missing object")),
            },
        }
    }

    fn attrs(&self, id: u32, node: &Node) -> FileAttrs {
        let clamp = |t: i64| t.clamp(0, i64::from(u32::MAX)) as u32;
        FileAttrs {
            kind: node.kind,
            mode: node.mode,
            uid: node.uid,
            gid: node.gid,
            size: node.size,
            blocks: node.size.div_ceil(512),
            nlink: node.nlink,
            atime: clamp(node.atime),
            mtime: clamp(node.mtime),
            ctime: clamp(node.ctime),
            rdev: node.rdev,
            inode: id,
        }
    }

    /// Walk `path` from the root. Hard links are followed, symbolic links
    /// are not.
    fn walk(&self, path: &str) -> Result<(u32, &Node)> {
        let mut id = OBJ_ROOT;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let (dir_id, dir) = self.resolve(id)?;
            if dir.kind != EntryKind::Dir {
                return Err(bad_arg(&format!("not a directory in {path:?}")));
            }
            if part == ".." {
                id = dir.parent;
                continue;
            }
            id = self
                .children
                .get(&dir_id)
                .and_then(|kids| {
                    kids.iter().copied().find(|kid| {
                        self.nodes
                            .get(kid)
                            .is_some_and(|n| n.name == part.as_bytes())
                    })
                })
                .ok_or_else(|| bad_arg(&format!("missing {path:?}")))?;
        }
        self.resolve(id)
    }

    /// Resolve a path to its object and attributes.
    pub fn lookup(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Found> {
        let (id, node) = self.walk(path)?;
        Ok(Found {
            id,
            attrs: self.attrs(id, node),
        })
    }

    /// Access, modification and change time in seconds since the epoch,
    /// in full: YAFFS stores 64-bit times where the writer had them, which
    /// the 32-bit fields of [`FileAttrs`] cannot hold.
    pub fn timestamps(&self, path: &str) -> Result<(i64, i64, i64)> {
        let (_, node) = self.walk(path)?;
        Ok((node.atime, node.mtime, node.ctime))
    }

    /// List the entries of a directory, sorted by name. Hard links report
    /// the object they stand for.
    pub fn list_path(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let (id, dir) = self.walk(path)?;
        if dir.kind != EntryKind::Dir {
            return Err(bad_arg("not a directory"));
        }
        let mut entries = Vec::new();
        for &kid in self.children.get(&id).map_or(&[][..], Vec::as_slice) {
            let Some(link) = self.nodes.get(&kid) else {
                continue;
            };
            if link.name == b"." || link.name == b".." {
                continue;
            }
            // A hard link whose target is gone is listed as what it is.
            let (inode, node) = self.resolve(kid).unwrap_or((kid, link));
            entries.push(DirEntry {
                name: String::from_utf8_lossy(&link.name).into_owned(),
                inode,
                kind: node.kind,
                size: if node.kind == EntryKind::Regular {
                    node.size
                } else {
                    0
                },
            });
        }
        Ok(entries)
    }

    /// Open a seekable reader over a regular file. Chunks that were never
    /// written read as zeros.
    pub fn open_file_reader<'a>(
        &'a self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let (_, node) = self.walk(path)?;
        if node.kind != EntryKind::Regular {
            return Err(bad_arg("expected a regular file"));
        }
        Ok(FileReader {
            dev,
            chunks: &node.chunks,
            len: node.size,
            pos: 0,
            data: u64::from(self.data),
            record: self.geom.record(),
        })
    }

    /// Read the target of a symbolic link without following it.
    pub fn read_symlink(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let (_, node) = self.walk(path)?;
        if node.kind != EntryKind::Symlink {
            return Err(bad_arg("expected a symbolic link"));
        }
        String::from_utf8(node.alias.clone())
            .map_err(|_| Error::Unsupported("yaffs: non-UTF-8 symbolic link".into()))
    }

    /// Extended attributes of a path (hard links: of their target). YAFFS2
    /// keeps them behind the object header, in the rest of its chunk.
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let (_, node) = self.walk(path)?;
        let (Some((rec, be)), true) = (node.header, self.data as usize > HEADER_SIZE) else {
            return Ok(Vec::new());
        };
        let mut tail = vec![0; self.data as usize - HEADER_SIZE];
        dev.read_at(
            u64::from(rec) * self.geom.record() + HEADER_SIZE as u64,
            &mut tail,
        )?;
        // Records of [i32 size][name NUL][value], ended by a size that is
        // not positive or does not fit.
        let mut out = Vec::new();
        let mut pos = 0usize;
        while let Some(record) = tail.get(pos..) {
            let size = rd32(record, 0, be) as usize;
            if size <= 4 || size > i32::MAX as usize || size >= tail.len() - pos {
                break;
            }
            let body = &record[4..size];
            let Some(end) = body.iter().position(|&b| b == 0) else {
                break;
            };
            out.push(XattrPair {
                name: String::from_utf8_lossy(&body[..end]).into_owned(),
                value: body[end + 1..].to_vec(),
            });
            pos += size;
        }
        Ok(out)
    }
}

impl Found {
    /// Object id of the resolved object (its inode number).
    pub fn object_id(&self) -> u32 {
        self.id
    }
}

/// A seekable YAFFS file. Each read maps the position to a chunk id and
/// reads that chunk's record, or yields zeros where the file has a hole.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    chunks: &'a BTreeMap<u32, u32>,
    len: u64,
    pos: u64,
    data: u64,
    record: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let within = self.pos % self.data;
        let n = (self.len - self.pos)
            .min(self.data - within)
            .min(buf.len() as u64) as usize;
        let buf = &mut buf[..n];
        let rec = u32::try_from(self.pos / self.data + 1)
            .ok()
            .and_then(|id| self.chunks.get(&id));
        match rec {
            Some(&rec) => self
                .dev
                .read_at(u64::from(rec) * self.record + within, buf)
                .map_err(io::Error::other)?,
            None => buf.fill(0),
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
            io::Error::new(io::ErrorKind::InvalidInput, "yaffs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
