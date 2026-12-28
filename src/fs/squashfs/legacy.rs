//! SquashFS 1.x, 2.x and 3.x on-disk layouts.
//!
//! These versions share the overall shape of SquashFS 4 — metadata blocks
//! addressed by `(block, offset)` references, an inode table, a directory
//! table, per-file block lists — but every structure is a packed C
//! bitfield struct written in the byte order of the machine that built
//! the image. A little-endian image packs bitfields from the least
//! significant bit of each byte, a big-endian one from the most
//! significant; [`Bits`] reads either.
//!
//! What differs between the versions:
//!
//! | | 1.x | 2.0 / 2.1 | 3.0 / 3.1 |
//! |---|---|---|---|
//! | superblock | 51 bytes, 32-bit offsets | 63 bytes, 32-bit offsets | 119 bytes, 64-bit offsets |
//! | inode header | type:4 mode:12 uid:4 gid:4 | type:4 mode:12 uid:8 gid:8 | + mtime, inode number |
//! | uid / gid | 48 uids in 3 groups of 16 selected by the type field, 15 gids | 256 uids, 255 gids | same |
//! | mtime | files and directories only | same | every inode |
//! | nlink | no | no | yes |
//! | file size | 32 bit | 32 bit | 32 bit, 64 bit in the extended inode |
//! | block list | `u16`, bit 15 = stored | `u32`, bit 24 = stored | same |
//! | fragments | no | 8-byte entries, 32-bit index | 16-byte entries, 64-bit index |
//! | directory header | count:8 start:24 | same | count:8 start:32 inode:32 |
//! | directory entry | offset:13 type:3 size:8 | same | + inode delta:16 |
//! | directory size | exact | exact | size + 3 |
//! | directory index | no | 2.1 (extended directory inode) | yes |
//! | export table | no | no | 3.1 |
//!
//! The decoders here turn those structures into the same in-memory
//! [`Inode`] and [`RawDirEntry`] values the version 4 reader produces, so
//! everything above them (path walking, file readers, the public API) is
//! shared. Layout facts come from the `squashfs_fs.h` of squashfs 1.3r3,
//! 2.0r2, 2.2-r2, 3.0 and 3.4.

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::EntryKind;
use crate::fs::squashfs::codec::Layout;
use crate::fs::squashfs::directory::RawDirEntry;
use crate::fs::squashfs::inode::{
    self, DirInode, FileInode, INODE_BASIC_BLOCK, INODE_BASIC_CHAR, INODE_BASIC_DIR,
    INODE_BASIC_FIFO, INODE_BASIC_FILE, INODE_BASIC_SOCKET, INODE_BASIC_SYMLINK, INODE_EXT_DIR,
    INODE_EXT_FILE, Inode, InodeHeader, SymlinkInode,
};
use crate::fs::squashfs::metablock::MetadataReader;
use crate::fs::squashfs::{Compression, Superblock};

/// `gid_idx` value meaning "same as the uid" (the on-disk sentinel is 15
/// in 1.x and 255 later).
pub(crate) const GID_IS_UID: u16 = u16::MAX;

/// Superblock flag bit: metadata blocks carry a check byte.
const FLAG_CHECK: u16 = 1 << 2;
/// Superblock flag bit: the image has an inode lookup (export) table.
const FLAG_EXPORT: u16 = 1 << 7;

/// Reads consecutive bitfields of a packed struct in either byte order.
pub(crate) struct Bits<'a> {
    buf: &'a [u8],
    pos: usize,
    big_endian: bool,
}

impl<'a> Bits<'a> {
    pub fn new(buf: &'a [u8], big_endian: bool) -> Self {
        Self {
            buf,
            pos: 0,
            big_endian,
        }
    }

    /// The next `n` (at most 64) bits as an unsigned value. Bits past the
    /// end of the buffer read as zero.
    pub fn get(&mut self, n: u32) -> u64 {
        let mut v = 0u64;
        for i in 0..n as usize {
            let p = self.pos + i;
            let byte = self.buf.get(p / 8).copied().unwrap_or(0);
            if self.big_endian {
                v = (v << 1) | u64::from((byte >> (7 - p % 8)) & 1);
            } else {
                v |= u64::from((byte >> (p % 8)) & 1) << i;
            }
        }
        self.pos += n as usize;
        v
    }

    fn u16(&mut self) -> u16 {
        self.get(16) as u16
    }

    fn u32(&mut self) -> u32 {
        self.get(32) as u32
    }
}

/// Parts of a version 1–3 superblock that have no place in
/// [`Superblock`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct LegacyInfo {
    pub layout: Layout,
    pub guid_start: u64,
    pub no_guids: u8,
}

/// Magics of the vendor LZMA forks, as the bytes at offset 0.
const LZMA_MAGICS: [&[u8; 4]; 6] = [b"shsq", b"qshs", b"sqlz", b"zlqs", b"hsqt", b"tqsh"];

/// `true` when `magic` is the first four bytes of a SquashFS image of any
/// version, byte order or vendor fork.
pub(crate) fn is_magic(magic: &[u8]) -> bool {
    let Some(m) = magic.get(..4) else {
        return false;
    };
    m == b"hsqs" || m == b"sqsh" || LZMA_MAGICS.iter().any(|l| m == *l)
}

/// Byte order and major version of the superblock in `buf`, from the
/// version field at offset 28: `Some((big_endian, major))` for versions
/// 1–4.
pub(crate) fn sniff(buf: &[u8]) -> Option<(bool, u16)> {
    if !is_magic(buf) {
        return None;
    }
    let v = buf.get(28..30)?;
    let le = u16::from_le_bytes([v[0], v[1]]);
    let be = u16::from_be_bytes([v[0], v[1]]);
    if (1..=4).contains(&le) {
        Some((false, le))
    } else if (1..=4).contains(&be) {
        Some((true, be))
    } else {
        None
    }
}

/// Decode a version 1–3 superblock. `None` when `buf` is not one (wrong
/// magic or version, or too short for its version).
pub(crate) fn parse_superblock(buf: &[u8]) -> Option<(Superblock, LegacyInfo)> {
    let (big_endian, major) = sniff(buf)?;
    let need = match major {
        1 => 51,
        2 => 63,
        3 => 119,
        _ => return None,
    };
    if buf.len() < need {
        return None;
    }
    let mut b = Bits::new(buf, big_endian);
    let magic = b.u32();
    let inode_count = b.u32();
    let bytes_used_2 = b.u32();
    let uid_start_2 = b.u32();
    let guid_start_2 = b.u32();
    let inode_table_start_2 = b.u32();
    let directory_table_start_2 = b.u32();
    let major = b.u16();
    let minor = b.u16();
    let block_size_1 = b.u16();
    let block_log = b.u16();
    let flags = b.get(8) as u16;
    let no_uids = b.get(8) as u16;
    let no_guids = b.get(8) as u8;
    let mkfs_time = b.u32();
    let root_inode = b.get(64);
    // Fields below exist from 2.0 on; `Bits` reads zeros past a 1.x
    // superblock, and they are not used for it.
    let block_size = b.u32();
    let fragments = b.u32();
    let fragment_table_start_2 = b.u32();
    let bytes_used = b.get(64);
    let uid_start = b.get(64);
    let guid_start = b.get(64);
    let inode_table_start = b.get(64);
    let directory_table_start = b.get(64);
    let fragment_table_start = b.get(64);
    let lookup_table_start = b.get(64);

    let lzma_magic = LZMA_MAGICS.iter().any(|l| buf.starts_with(*l));
    let layout = Layout {
        major,
        minor,
        big_endian,
        check_data: flags & FLAG_CHECK != 0,
    };
    let wide = major == 3;
    let sb = Superblock {
        magic,
        inode_count,
        mkfs_time,
        block_size: if major == 1 {
            u32::from(block_size_1)
        } else {
            block_size
        },
        fragment_count: if major == 1 { 0 } else { fragments },
        // Not recorded on disk before 4.0; refined once a block decodes.
        compression: if lzma_magic {
            Compression::Lzma
        } else {
            Compression::Gzip
        },
        block_log,
        flags,
        id_count: no_uids,
        major,
        minor,
        root_inode,
        bytes_used: if wide {
            bytes_used
        } else {
            u64::from(bytes_used_2)
        },
        id_table_start: if wide {
            uid_start
        } else {
            u64::from(uid_start_2)
        },
        xattr_id_table_start: u64::MAX,
        inode_table_start: if wide {
            inode_table_start
        } else {
            u64::from(inode_table_start_2)
        },
        directory_table_start: if wide {
            directory_table_start
        } else {
            u64::from(directory_table_start_2)
        },
        fragment_table_start: match major {
            1 => u64::MAX,
            2 => u64::from(fragment_table_start_2),
            _ => fragment_table_start,
        },
        export_table_start: if wide && minor >= 1 && flags & FLAG_EXPORT != 0 {
            lookup_table_start
        } else {
            u64::MAX
        },
        big_endian,
    };
    let info = LegacyInfo {
        layout,
        guid_start: if wide {
            guid_start
        } else {
            u64::from(guid_start_2)
        },
        no_guids,
    };
    Some((sb, info))
}

/// The uid and gid tables of a version 1–3 image: plain arrays of
/// 32-bit ids in the image's byte order.
#[derive(Debug, Default)]
pub(crate) struct LegacyIds {
    uids: Vec<u32>,
    gids: Vec<u32>,
}

impl LegacyIds {
    pub fn load(dev: &mut dyn BlockDevice, sb: &Superblock, info: &LegacyInfo) -> Result<Self> {
        let mut table = |start: u64, count: usize| -> Result<Vec<u32>> {
            // At most 256 entries: the counts are single bytes on disk.
            let mut raw = vec![0u8; count.min(256) * 4];
            if !raw.is_empty() {
                dev.read_at(start, &mut raw)?;
            }
            Ok(raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&c| info.layout.u32(c))
                .collect())
        };
        Ok(Self {
            uids: table(sb.id_table_start, usize::from(sb.id_count))?,
            gids: table(info.guid_start, usize::from(info.no_guids))?,
        })
    }

    /// Out-of-range indices resolve to 0, as for the version 4 id table.
    pub fn uid(&self, idx: u16) -> u32 {
        self.uids.get(usize::from(idx)).copied().unwrap_or(0)
    }

    pub fn gid(&self, gid_idx: u16, uid_idx: u16) -> u32 {
        if gid_idx == GID_IS_UID {
            self.uid(uid_idx)
        } else {
            self.gids.get(usize::from(gid_idx)).copied().unwrap_or(0)
        }
    }
}

/// Inode number the Linux drivers for 1.x and 2.x synthesised from an
/// inode's position; those versions store none.
fn synth_inode_number(block: u64, offset: u16) -> u32 {
    (block as u32)
        .wrapping_shl(8)
        .wrapping_add(u32::from(offset) >> 2)
        .wrapping_add(1)
}

/// Device numbers are 16 bits before 4.0: major in the high byte, minor
/// in the low byte, which is also their Linux `dev_t` encoding.
fn rdev_from_old(rdev: u16) -> u32 {
    u32::from(rdev)
}

/// Normalise a block-list word to the version 4 form: on-disk size in the
/// low 24 bits, bit 24 set for a stored block.
fn block_word_v1(w: u16) -> u32 {
    let stored = w & 0x8000 != 0;
    match (w & 0x7FFF, stored) {
        // A stored block of exactly 32 KiB has no size bits left.
        (0, true) => 0x8000 | 0x0100_0000,
        (size, true) => u32::from(size) | 0x0100_0000,
        (size, false) => u32::from(size),
    }
}

struct Cursor<'a, 'd> {
    dev: &'d mut dyn BlockDevice,
    mr: &'a mut MetadataReader,
    block: u64,
    offset: usize,
}

impl Cursor<'_, '_> {
    fn take(&mut self, n: usize) -> Result<Vec<u8>> {
        let (bytes, nb, no) = self.mr.read(self.dev, self.block, self.offset, n)?;
        self.block = nb;
        self.offset = no;
        Ok(bytes)
    }

    /// The `count`-entry block list that ends a file inode.
    fn block_list(&mut self, count: usize, layout: Layout) -> Result<Vec<u32>> {
        let width = if layout.major == 1 { 2 } else { 4 };
        // `count` derives from the untrusted file size; the list lives in
        // the metadata area, so it cannot outgrow the device.
        let cap = (self.dev.total_size() / width as u64).min(inode::MAX_BLOCK_SIZE_ENTRIES as u64);
        if count as u64 > cap {
            return Err(crate::Error::InvalidImage(format!(
                "squashfs: file inode block-size count {count} exceeds device-bounded cap {cap}"
            )));
        }
        let raw = self.take(count * width)?;
        Ok(if width == 2 {
            raw.as_chunks::<2>()
                .0
                .iter()
                .map(|&c| block_word_v1(layout.u16(c)))
                .collect()
        } else {
            raw.as_chunks::<4>()
                .0
                .iter()
                .map(|&c| layout.u32(c))
                .collect()
        })
    }

    fn symlink_target(&mut self, size: u16) -> Result<String> {
        Ok(inode::lossy_string(self.take(usize::from(size))?))
    }
}

fn device_kind(kind: u16) -> EntryKind {
    match kind {
        INODE_BASIC_BLOCK => EntryKind::Block,
        INODE_BASIC_CHAR => EntryKind::Char,
        INODE_BASIC_FIFO => EntryKind::Fifo,
        _ => EntryKind::Socket,
    }
}

fn bad_type(t: u64) -> crate::Error {
    crate::Error::InvalidImage(format!("squashfs: unknown inode type {t}"))
}

/// Read the inode at `(block, offset)` of a version 1–3 image. `mr` must
/// be anchored at the inode table.
pub(crate) fn read_inode(
    dev: &mut dyn BlockDevice,
    mr: &mut MetadataReader,
    layout: Layout,
    sb: &Superblock,
    block: u64,
    offset: u16,
) -> Result<Inode> {
    let cur = Cursor {
        dev,
        mr,
        block,
        offset: usize::from(offset),
    };
    match layout.major {
        1 => read_inode_v1(cur, layout, sb, synth_inode_number(block, offset)),
        2 => read_inode_v2(cur, layout, sb, synth_inode_number(block, offset)),
        _ => read_inode_v3(cur, layout, sb),
    }
}

fn read_inode_v1(
    mut cur: Cursor<'_, '_>,
    layout: Layout,
    sb: &Superblock,
    ino: u32,
) -> Result<Inode> {
    let be = layout.big_endian;
    let (start_block, start_offset) = (cur.block, cur.offset);
    let base = cur.take(3)?;
    let mut b = Bits::new(&base, be);
    let raw_type = b.get(4);
    let mode = b.get(12) as u16;
    let uid = b.get(4) as u16;
    let guid = b.get(4) as u16;
    let gid_idx = if guid == 15 { GID_IS_UID } else { guid };
    let header = |kind: u16, uid_idx: u16, mtime: u32| InodeHeader {
        kind,
        permissions: mode,
        uid_idx,
        gid_idx,
        mtime,
        inode_number: ino,
    };
    if raw_type == 0 {
        // Fifo / socket: one more byte carries the real type and the uid
        // group.
        cur.block = start_block;
        cur.offset = start_offset;
        let ipc = cur.take(4)?;
        let mut b = Bits::new(&ipc, be);
        b.get(24);
        let kind = if b.get(4) == u64::from(INODE_BASIC_SOCKET) {
            INODE_BASIC_SOCKET
        } else {
            INODE_BASIC_FIFO
        };
        let group = b.get(4) as u16;
        return Ok(Inode::Other {
            header: header(kind, group * 16 + uid, sb.mkfs_time),
            kind: device_kind(kind),
            xattr_index: u32::MAX,
            nlink: 1,
            rdev: 0,
        });
    }
    // Types 1..=5 repeat three times; the repeat selects one of three
    // groups of 16 uids.
    let kind = ((raw_type - 1) % 5 + 1) as u16;
    let uid_idx = ((raw_type - 1) / 5) as u16 * 16 + uid;
    match kind {
        INODE_BASIC_DIR => {
            let rest = cur.take(11)?;
            let mut b = Bits::new(&rest, be);
            let file_size = b.get(19) as u32;
            let block_offset = b.get(13) as u16;
            let mtime = b.u32();
            let block_index = b.get(24) as u32;
            Ok(Inode::Dir(DirInode {
                header: header(kind, uid_idx, mtime),
                block_index,
                block_offset,
                file_size,
                parent_inode: 0,
                xattr_index: u32::MAX,
                nlink: 2,
            }))
        }
        INODE_BASIC_FILE => {
            let rest = cur.take(12)?;
            let mut b = Bits::new(&rest, be);
            let mtime = b.u32();
            let blocks_start = u64::from(b.u32());
            let file_size = u64::from(b.u32());
            let count = inode::full_block_count(file_size, u64::from(sb.block_size), false);
            let block_sizes = cur.block_list(count, layout)?;
            Ok(Inode::File(FileInode {
                header: header(kind, uid_idx, mtime),
                blocks_start,
                file_size,
                fragment_index: u32::MAX,
                fragment_offset: 0,
                block_sizes,
                xattr_index: u32::MAX,
                nlink: 1,
            }))
        }
        INODE_BASIC_SYMLINK => {
            let rest = cur.take(2)?;
            let size = Bits::new(&rest, be).u16();
            Ok(Inode::Symlink(SymlinkInode {
                header: header(kind, uid_idx, sb.mkfs_time),
                target: cur.symlink_target(size)?,
                xattr_index: u32::MAX,
                nlink: 1,
            }))
        }
        _ => {
            // Block or character device.
            let rest = cur.take(2)?;
            let rdev = Bits::new(&rest, be).u16();
            Ok(Inode::Other {
                header: header(kind, uid_idx, sb.mkfs_time),
                kind: device_kind(kind),
                xattr_index: u32::MAX,
                nlink: 1,
                rdev: rdev_from_old(rdev),
            })
        }
    }
}

fn read_inode_v2(
    mut cur: Cursor<'_, '_>,
    layout: Layout,
    sb: &Superblock,
    ino: u32,
) -> Result<Inode> {
    let be = layout.big_endian;
    let base = cur.take(4)?;
    let mut b = Bits::new(&base, be);
    let raw_type = b.get(4);
    let mode = b.get(12) as u16;
    let uid_idx = b.get(8) as u16;
    let guid = b.get(8) as u16;
    let gid_idx = if guid == 255 { GID_IS_UID } else { guid };
    let header = |kind: u16, mtime: u32| InodeHeader {
        kind,
        permissions: mode,
        uid_idx,
        gid_idx,
        mtime,
        inode_number: ino,
    };
    let kind = raw_type as u16;
    match kind {
        INODE_BASIC_DIR | INODE_EXT_DIR => {
            let ext = kind == INODE_EXT_DIR;
            let rest = cur.take(if ext { 14 } else { 11 })?;
            let mut b = Bits::new(&rest, be);
            let file_size = b.get(if ext { 27 } else { 19 }) as u32;
            let block_offset = b.get(13) as u16;
            let mtime = b.u32();
            let block_index = b.get(24) as u32;
            Ok(Inode::Dir(DirInode {
                header: header(kind, mtime),
                block_index,
                block_offset,
                file_size,
                parent_inode: 0,
                xattr_index: u32::MAX,
                nlink: 2,
            }))
        }
        INODE_BASIC_FILE => {
            let rest = cur.take(20)?;
            let mut b = Bits::new(&rest, be);
            let mtime = b.u32();
            let blocks_start = u64::from(b.u32());
            let fragment_index = b.u32();
            let fragment_offset = b.u32();
            let file_size = u64::from(b.u32());
            let count = inode::full_block_count(
                file_size,
                u64::from(sb.block_size),
                fragment_index != u32::MAX,
            );
            let block_sizes = cur.block_list(count, layout)?;
            Ok(Inode::File(FileInode {
                header: header(kind, mtime),
                blocks_start,
                file_size,
                fragment_index,
                fragment_offset,
                block_sizes,
                xattr_index: u32::MAX,
                nlink: 1,
            }))
        }
        INODE_BASIC_SYMLINK => {
            let rest = cur.take(2)?;
            let size = Bits::new(&rest, be).u16();
            Ok(Inode::Symlink(SymlinkInode {
                header: header(kind, sb.mkfs_time),
                target: cur.symlink_target(size)?,
                xattr_index: u32::MAX,
                nlink: 1,
            }))
        }
        INODE_BASIC_BLOCK | INODE_BASIC_CHAR => {
            let rest = cur.take(2)?;
            let rdev = Bits::new(&rest, be).u16();
            Ok(Inode::Other {
                header: header(kind, sb.mkfs_time),
                kind: device_kind(kind),
                xattr_index: u32::MAX,
                nlink: 1,
                rdev: rdev_from_old(rdev),
            })
        }
        INODE_BASIC_FIFO | INODE_BASIC_SOCKET => Ok(Inode::Other {
            header: header(kind, sb.mkfs_time),
            kind: device_kind(kind),
            xattr_index: u32::MAX,
            nlink: 1,
            rdev: 0,
        }),
        _ => Err(bad_type(raw_type)),
    }
}

fn read_inode_v3(mut cur: Cursor<'_, '_>, layout: Layout, sb: &Superblock) -> Result<Inode> {
    let be = layout.big_endian;
    let base = cur.take(12)?;
    let mut b = Bits::new(&base, be);
    let raw_type = b.get(4);
    let mode = b.get(12) as u16;
    let uid_idx = b.get(8) as u16;
    let guid = b.get(8) as u16;
    let kind = raw_type as u16;
    let header = InodeHeader {
        kind,
        permissions: mode,
        uid_idx,
        gid_idx: if guid == 255 { GID_IS_UID } else { guid },
        mtime: b.u32(),
        inode_number: b.u32(),
    };
    match kind {
        INODE_BASIC_DIR | INODE_EXT_DIR => {
            let ext = kind == INODE_EXT_DIR;
            let rest = cur.take(if ext { 19 } else { 16 })?;
            let mut b = Bits::new(&rest, be);
            let nlink = b.u32();
            let raw_size = b.get(if ext { 27 } else { 19 }) as u32;
            let block_offset = b.get(13) as u16;
            let block_index = b.u32();
            if ext {
                b.get(16); // index count
            }
            let parent_inode = b.u32();
            Ok(Inode::Dir(DirInode {
                header,
                block_index,
                block_offset,
                // Stored with 3 added, for "." and "..".
                file_size: raw_size.saturating_sub(3),
                parent_inode,
                xattr_index: u32::MAX,
                nlink,
            }))
        }
        INODE_BASIC_FILE | INODE_EXT_FILE => {
            let ext = kind == INODE_EXT_FILE;
            let rest = cur.take(if ext { 28 } else { 20 })?;
            let mut b = Bits::new(&rest, be);
            let nlink = if ext { b.u32() } else { 1 };
            let blocks_start = b.get(64);
            let fragment_index = b.u32();
            let fragment_offset = b.u32();
            let file_size = if ext { b.get(64) } else { u64::from(b.u32()) };
            let count = inode::full_block_count(
                file_size,
                u64::from(sb.block_size),
                fragment_index != u32::MAX,
            );
            let block_sizes = cur.block_list(count, layout)?;
            Ok(Inode::File(FileInode {
                header,
                blocks_start,
                file_size,
                fragment_index,
                fragment_offset,
                block_sizes,
                xattr_index: u32::MAX,
                nlink,
            }))
        }
        INODE_BASIC_SYMLINK => {
            let rest = cur.take(6)?;
            let mut b = Bits::new(&rest, be);
            let nlink = b.u32();
            let size = b.u16();
            Ok(Inode::Symlink(SymlinkInode {
                header,
                target: cur.symlink_target(size)?,
                xattr_index: u32::MAX,
                nlink,
            }))
        }
        INODE_BASIC_BLOCK | INODE_BASIC_CHAR => {
            let rest = cur.take(6)?;
            let mut b = Bits::new(&rest, be);
            let nlink = b.u32();
            let rdev = b.u16();
            Ok(Inode::Other {
                header,
                kind: device_kind(kind),
                xattr_index: u32::MAX,
                nlink,
                rdev: rdev_from_old(rdev),
            })
        }
        INODE_BASIC_FIFO | INODE_BASIC_SOCKET => {
            let rest = cur.take(4)?;
            let nlink = Bits::new(&rest, be).u32();
            Ok(Inode::Other {
                header,
                kind: device_kind(kind),
                xattr_index: u32::MAX,
                nlink,
                rdev: 0,
            })
        }
        _ => Err(bad_type(raw_type)),
    }
}

/// Read every entry of a version 1–3 directory. `mr` must be anchored at
/// the directory table. At most `max_entries` are returned; more is an
/// error.
pub(crate) fn read_directory_entries(
    dev: &mut dyn BlockDevice,
    mr: &mut MetadataReader,
    layout: Layout,
    dir: &DirInode,
    max_entries: usize,
) -> Result<Vec<RawDirEntry>> {
    let be = layout.big_endian;
    let v3 = layout.major == 3;
    let (header_len, entry_len) = if v3 { (9, 5) } else { (4, 3) };
    let mut cur = Cursor {
        dev,
        mr,
        block: u64::from(dir.block_index),
        offset: usize::from(dir.block_offset),
    };
    let truncated =
        || crate::Error::InvalidImage("squashfs: directory listing truncated mid-entry".into());
    let mut remaining = dir.file_size as usize;
    let mut out = Vec::new();
    while remaining >= header_len {
        let hdr = cur.take(header_len)?;
        remaining -= header_len;
        let mut b = Bits::new(&hdr, be);
        let count = b.get(8) as usize + 1;
        let start_block = if v3 { b.u32() } else { b.get(24) as u32 };
        let base_inode = if v3 { b.u32() } else { 0 };
        for _ in 0..count {
            if remaining < entry_len {
                return Err(truncated());
            }
            let fixed = cur.take(entry_len)?;
            remaining -= entry_len;
            let mut b = Bits::new(&fixed, be);
            let inode_offset = b.get(13) as u16;
            let inode_type = b.get(3) as u16;
            let name_len = b.get(8) as usize + 1;
            let inode_number = if v3 {
                base_inode.wrapping_add(i32::from(b.u16() as i16) as u32)
            } else {
                synth_inode_number(u64::from(start_block), inode_offset)
            };
            if remaining < name_len {
                return Err(truncated());
            }
            let name = inode::lossy_string(cur.take(name_len)?);
            remaining -= name_len;
            if out.len() >= max_entries {
                return Err(crate::Error::InvalidImage(
                    "squashfs: directory has more entries than the image can hold".into(),
                ));
            }
            out.push(RawDirEntry {
                name,
                inode_block: start_block,
                inode_offset,
                inode_type,
                inode_number,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitfields_unpack_in_both_byte_orders() {
        // type:4 = 0x2, mode:12 = 0x1A4 (0644), uid:8 = 7, gid:8 = 255.
        let le = [0x42, 0x1A, 0x07, 0xFF];
        let mut b = Bits::new(&le, false);
        assert_eq!(
            (b.get(4), b.get(12), b.get(8), b.get(8)),
            (2, 0x1A4, 7, 255)
        );
        let be = [0x21, 0xA4, 0x07, 0xFF];
        let mut b = Bits::new(&be, true);
        assert_eq!(
            (b.get(4), b.get(12), b.get(8), b.get(8)),
            (2, 0x1A4, 7, 255)
        );
        // Fields crossing byte boundaries at odd widths (19 + 13 bits).
        let v = ((0x5_1234u32) | (0x0ABCu32 << 19)).to_le_bytes();
        let mut b = Bits::new(&v, false);
        assert_eq!((b.get(19), b.get(13)), (0x5_1234, 0x0ABC));
        let v = ((0x5_1234u32 << 13) | 0x0ABC).to_be_bytes();
        let mut b = Bits::new(&v, true);
        assert_eq!((b.get(19), b.get(13)), (0x5_1234, 0x0ABC));
        // Past the end reads zero.
        assert_eq!(Bits::new(&[], true).get(40), 0);
    }

    #[test]
    fn v1_block_words() {
        assert_eq!(block_word_v1(0x0123), 0x0123);
        assert_eq!(block_word_v1(0x8123), 0x0100_0123);
        assert_eq!(block_word_v1(0x8000), 0x0100_8000);
        assert_eq!(block_word_v1(0), 0);
    }

    #[test]
    fn sniff_reads_version_in_either_order() {
        let mut sb = [0u8; 64];
        sb[..4].copy_from_slice(b"sqsh");
        sb[28..30].copy_from_slice(&3u16.to_be_bytes());
        assert_eq!(sniff(&sb), Some((true, 3)));
        sb[..4].copy_from_slice(b"hsqt");
        sb[28..30].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(sniff(&sb), Some((false, 2)));
        sb[28..30].copy_from_slice(&9u16.to_le_bytes());
        assert_eq!(sniff(&sb), None);
        sb[..4].copy_from_slice(b"nope");
        assert_eq!(sniff(&sb), None);
    }
}
