//! On-flash structures of UBIFS (`fs/ubifs/ubifs-media.h`): the common
//! node header, keys, and the nodes a reader decodes. Everything is
//! little-endian.

use super::invalid;
use crate::Result;

pub(super) const NODE_MAGIC: u32 = 0x0610_1831;
/// Size of the common header every node starts with.
pub(super) const CH_SZ: usize = 24;
/// Every node starts on a multiple of this.
pub(super) const ALIGN: usize = 8;
/// Bytes that fill gaps too small for a padding node.
pub(super) const PADDING_BYTE: u8 = 0xce;

pub(super) const NODE_INO: u8 = 0;
pub(super) const NODE_DATA: u8 = 1;
pub(super) const NODE_DENT: u8 = 2;
pub(super) const NODE_XENT: u8 = 3;
pub(super) const NODE_TRUN: u8 = 4;
pub(super) const NODE_PAD: u8 = 5;
pub(super) const NODE_SB: u8 = 6;
pub(super) const NODE_MST: u8 = 7;
pub(super) const NODE_REF: u8 = 8;
pub(super) const NODE_IDX: u8 = 9;
pub(super) const NODE_CS: u8 = 10;
pub(super) const NODE_ORPH: u8 = 11;
pub(super) const NODE_AUTH: u8 = 12;

pub(super) const SB_NODE_SZ: usize = 4096;
pub(super) const MST_NODE_SZ: usize = 512;
pub(super) const INO_NODE_SZ: usize = 160;
pub(super) const DATA_NODE_SZ: usize = 48;
pub(super) const DENT_NODE_SZ: usize = 56;
pub(super) const TRUN_NODE_SZ: usize = 56;
pub(super) const PAD_NODE_SZ: usize = 28;
pub(super) const REF_NODE_SZ: usize = 64;
pub(super) const CS_NODE_SZ: usize = 32;
pub(super) const ORPH_NODE_SZ: usize = 32;
pub(super) const IDX_NODE_SZ: usize = 28;
/// Size of a branch of an index node before its (optional) hash.
pub(super) const BRANCH_SZ: usize = 20;

/// File data is cut into blocks of this size, one data node each.
pub(super) const BLOCK_SIZE: usize = 4096;
/// Most bytes an inode node carries inline (symlink target, xattr value).
pub(super) const MAX_INO_DATA: usize = 4096;
pub(super) const MAX_NLEN: usize = 255;
pub(super) const ROOT_INO: u32 = 1;

pub(super) const MST_LNUM: u32 = 1;
pub(super) const LOG_LNUM: u32 = 3;
pub(super) const MIN_LEB_SZ: u32 = 8 * 1024;
pub(super) const MAX_LEB_SZ: u32 = 2 * 1024 * 1024;
pub(super) const MAX_LEVELS: u16 = 512;

pub(super) const KEY_INO: u32 = 0;
pub(super) const KEY_DATA: u32 = 1;
pub(super) const KEY_DENT: u32 = 2;
pub(super) const KEY_XENT: u32 = 3;
/// The low 29 bits of the second key word: a name hash or a block number.
pub(super) const KEY_VALUE_MASK: u32 = 0x1fff_ffff;

pub(super) const FLG_BIGLPT: u32 = 0x02;
pub(super) const FLG_SPACE_FIXUP: u32 = 0x04;
pub(super) const FLG_DOUBLE_HASH: u32 = 0x08;
pub(super) const FLG_ENCRYPTION: u32 = 0x10;
pub(super) const FLG_AUTHENTICATION: u32 = 0x20;
const FLG_MASK: u32 = 0x3e;

pub(super) const MST_DIRTY: u32 = 1;
pub(super) const MST_NO_ORPHS: u32 = 2;

pub(super) const INO_CRYPT_FL: u32 = 0x40;

pub(super) const COMPR_NONE: u16 = 0;
pub(super) const COMPR_LZO: u16 = 1;
pub(super) const COMPR_ZLIB: u16 = 2;
pub(super) const COMPR_ZSTD: u16 = 3;

pub(super) fn le16(buf: &[u8], off: usize) -> u16 {
    let mut word = [0; 2];
    if let Some(src) = buf.get(off..off.saturating_add(2)) {
        word.copy_from_slice(src);
    }
    u16::from_le_bytes(word)
}

pub(super) fn le32(buf: &[u8], off: usize) -> u32 {
    let mut word = [0; 4];
    if let Some(src) = buf.get(off..off.saturating_add(4)) {
        word.copy_from_slice(src);
    }
    u32::from_le_bytes(word)
}

pub(super) fn le64(buf: &[u8], off: usize) -> u64 {
    u64::from(le32(buf, off)) | (u64::from(le32(buf, off.saturating_add(4))) << 32)
}

/// CRC-32 as UBIFS computes it: seed `0xffffffff`, no final inversion.
pub(super) fn crc(data: &[u8]) -> u32 {
    !crate::crc::crc32(data)
}

/// A key in the "simple" format: inode number in the high word, then
/// three bits of key type and 29 bits of hash or block number. Comparing
/// the integers orders keys the way the index does.
pub(super) type Key = u64;

pub(super) fn key(inum: u32, ty: u32, value: u32) -> Key {
    (u64::from(inum) << 32) | u64::from((ty << 29) | (value & KEY_VALUE_MASK))
}

pub(super) fn key_at(buf: &[u8], off: usize) -> Key {
    (u64::from(le32(buf, off)) << 32) | u64::from(le32(buf, off.saturating_add(4)))
}

pub(super) fn key_inum(key: Key) -> u32 {
    (key >> 32) as u32
}

pub(super) fn key_type(key: Key) -> u32 {
    (key as u32) >> 29
}

pub(super) fn key_value(key: Key) -> u32 {
    key as u32 & KEY_VALUE_MASK
}

/// First and last key of everything that belongs to inode `inum`.
pub(super) fn inode_span(inum: u32) -> (Key, Key) {
    (u64::from(inum) << 32, (u64::from(inum) << 32) | 0xffff_ffff)
}

/// First and last key of one key type of inode `inum`.
pub(super) fn type_span(inum: u32, ty: u32) -> (Key, Key) {
    (key(inum, ty, 0), key(inum, ty, KEY_VALUE_MASK))
}

/// The R5 name hash (`key_r5_hash`): bytes are signed.
fn r5(name: &[u8]) -> u32 {
    let mut a = 0u32;
    for &b in name {
        let c = i32::from(b as i8);
        a = a.wrapping_add((c << 4) as u32);
        a = a.wrapping_add((c >> 4) as u32);
        a = a.wrapping_mul(11);
    }
    a
}

/// The debugging name hash (`key_test_hash`): the first four bytes.
fn test_hash(name: &[u8]) -> u32 {
    let mut word = [0u8; 4];
    let n = name.len().min(4);
    word[..n].copy_from_slice(&name[..n]);
    u32::from_le_bytes(word)
}

/// Hash of a directory-entry or xattr name as stored in keys. `key_hash`
/// is the superblock's hash type (0 R5, 1 test).
pub(super) fn name_hash(key_hash: u8, name: &[u8]) -> u32 {
    let h = if key_hash == 0 {
        r5(name)
    } else {
        test_hash(name)
    } & KEY_VALUE_MASK;
    // 0 and 1 are "." and "..", 2 is the end-of-directory position.
    if h <= 2 { h + 3 } else { h }
}

/// The common header of a node that passed its checks.
#[derive(Clone, Copy)]
pub(super) struct Ch {
    pub sqnum: u64,
    pub len: u32,
    pub node_type: u8,
}

/// Validate the node at the start of `buf`: magic, a length that fits
/// `buf`, and the CRC. `None` when any of them is wrong.
pub(super) fn check_node(buf: &[u8]) -> Option<Ch> {
    if buf.len() < CH_SZ || le32(buf, 0) != NODE_MAGIC {
        return None;
    }
    let len = le32(buf, 16);
    let body = buf.get(8..len as usize)?;
    if (len as usize) < CH_SZ || crc(body) != le32(buf, 4) {
        return None;
    }
    Some(Ch {
        sqnum: le64(buf, 8),
        len,
        node_type: buf[20],
    })
}

/// Position of a node: eraseblock, offset inside it, length.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Loc {
    pub lnum: u32,
    pub offs: u32,
    pub len: u32,
}

/// The superblock node (LEB 0).
#[derive(Clone)]
pub(super) struct Superblock {
    pub key_hash: u8,
    pub flags: u32,
    pub min_io_size: u32,
    pub leb_size: u32,
    pub leb_cnt: u32,
    pub max_leb_cnt: u32,
    pub max_bud_bytes: u64,
    pub log_lebs: u32,
    pub lpt_lebs: u32,
    pub orph_lebs: u32,
    pub jhead_cnt: u32,
    pub fanout: u32,
    pub fmt_version: u32,
    pub default_compr: u16,
    pub rp_size: u64,
    pub time_gran: u32,
    pub uuid: [u8; 16],
    pub ro_compat_version: u32,
    pub hmac_wkm: [u8; 64],
    pub hash_algo: u16,
}

fn array<const N: usize>(buf: &[u8], off: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(src) = buf.get(off..off.saturating_add(N)) {
        out.copy_from_slice(src);
    }
    out
}

impl Superblock {
    /// Decode a superblock node whose header was already checked.
    pub(super) fn parse(node: &[u8]) -> Result<Self> {
        if node.len() < SB_NODE_SZ {
            return Err(invalid("superblock node is too short"));
        }
        let sb = Self {
            key_hash: node[26],
            flags: le32(node, 28),
            min_io_size: le32(node, 32),
            leb_size: le32(node, 36),
            leb_cnt: le32(node, 40),
            max_leb_cnt: le32(node, 44),
            max_bud_bytes: le64(node, 48),
            log_lebs: le32(node, 56),
            lpt_lebs: le32(node, 60),
            orph_lebs: le32(node, 64),
            jhead_cnt: le32(node, 68),
            fanout: le32(node, 72),
            fmt_version: le32(node, 80),
            default_compr: le16(node, 84),
            rp_size: le64(node, 96),
            time_gran: le32(node, 104),
            uuid: array(node, 108),
            ro_compat_version: le32(node, 124),
            hmac_wkm: array(node, 192),
            hash_algo: le16(node, 256),
        };
        if node[27] != 0 {
            return Err(crate::Error::Unsupported(format!(
                "ubifs: key format {} (only the simple format exists)",
                node[27]
            )));
        }
        if sb.key_hash > 1 {
            return Err(crate::Error::Unsupported(format!(
                "ubifs: key hash type {}",
                sb.key_hash
            )));
        }
        if sb.fmt_version < 3 || (sb.fmt_version > 5 && sb.ro_compat_version > 0) {
            return Err(crate::Error::Unsupported(format!(
                "ubifs: on-flash format version {} (read-only compatibility version {})",
                sb.fmt_version, sb.ro_compat_version
            )));
        }
        if sb.flags & !FLG_MASK != 0 {
            return Err(crate::Error::Unsupported(format!(
                "ubifs: unknown superblock flags {:#x}",
                sb.flags & !FLG_MASK
            )));
        }
        if !(MIN_LEB_SZ..=MAX_LEB_SZ).contains(&sb.leb_size)
            || !sb.leb_size.is_multiple_of(ALIGN as u32)
        {
            return Err(invalid(format!("bad LEB size {}", sb.leb_size)));
        }
        if sb.fanout < 2 || sb.log_lebs == 0 {
            return Err(invalid("bad superblock geometry"));
        }
        if sb.main_first().is_none_or(|m| m >= sb.leb_cnt) {
            return Err(invalid("the log, LPT and orphan areas leave no main area"));
        }
        Ok(sb)
    }

    /// First LEB of the orphan area.
    pub(super) fn orph_first(&self) -> Option<u32> {
        LOG_LNUM
            .checked_add(self.log_lebs)?
            .checked_add(self.lpt_lebs)
    }

    /// First LEB of the main area (index, data and journal buds).
    pub(super) fn main_first(&self) -> Option<u32> {
        self.orph_first()?.checked_add(self.orph_lebs)
    }
}

/// The master node (two copies, LEBs 1 and 2).
#[derive(Clone)]
pub(super) struct Master {
    pub sqnum: u64,
    pub highest_inum: u64,
    pub cmt_no: u64,
    pub flags: u32,
    pub log_lnum: u32,
    pub root: Loc,
    pub total_free: u64,
    pub total_dirty: u64,
    pub hash_root_idx: [u8; 64],
}

impl Master {
    pub(super) fn parse(node: &[u8], ch: Ch) -> Option<Self> {
        (node.len() >= MST_NODE_SZ).then(|| Self {
            sqnum: ch.sqnum,
            highest_inum: le64(node, 24),
            cmt_no: le64(node, 32),
            flags: le32(node, 40),
            log_lnum: le32(node, 44),
            root: Loc {
                lnum: le32(node, 48),
                offs: le32(node, 52),
                len: le32(node, 56),
            },
            total_free: le64(node, 80),
            total_dirty: le64(node, 88),
            hash_root_idx: array(node, 168),
        })
    }
}

/// An inode node.
#[derive(Clone)]
pub(super) struct Inode {
    pub inum: u32,
    pub size: u64,
    pub atime: u64,
    pub ctime: u64,
    pub mtime: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub flags: u32,
    pub xattr_size: u32,
    /// Inline data: a symlink target, a device number or an xattr value.
    pub data: Vec<u8>,
}

impl Inode {
    pub(super) fn parse(node: &[u8]) -> Result<Self> {
        let data_len = le32(node, 112) as usize;
        let data = node
            .get(INO_NODE_SZ..INO_NODE_SZ.saturating_add(data_len))
            .filter(|_| data_len <= MAX_INO_DATA)
            .ok_or_else(|| invalid("inode data does not fit its node"))?;
        Ok(Self {
            inum: key_inum(key_at(node, 24)),
            size: le64(node, 48),
            atime: le64(node, 56),
            ctime: le64(node, 64),
            mtime: le64(node, 72),
            nlink: le32(node, 92),
            uid: le32(node, 96),
            gid: le32(node, 100),
            mode: le32(node, 104),
            flags: le32(node, 108),
            xattr_size: le32(node, 120),
            data: data.to_vec(),
        })
    }
}

/// A directory entry or extended attribute entry node.
#[derive(Clone)]
pub(super) struct Dent {
    pub key: Key,
    /// Target inode; 0 marks a deletion in the journal.
    pub inum: u64,
    pub itype: u8,
    pub cookie: u32,
    /// The name as stored (ciphertext in an encrypted directory).
    pub name: Vec<u8>,
}

impl Dent {
    pub(super) fn parse(node: &[u8]) -> Result<Self> {
        let nlen = usize::from(le16(node, 50));
        let name = node
            .get(DENT_NODE_SZ..DENT_NODE_SZ.saturating_add(nlen))
            .filter(|_| nlen <= MAX_NLEN)
            .ok_or_else(|| invalid("entry name does not fit its node"))?;
        Ok(Self {
            key: key_at(node, 24),
            inum: le64(node, 40),
            itype: node.get(49).copied().unwrap_or(0),
            cookie: le32(node, 52),
            name: name.to_vec(),
        })
    }
}

/// One node found by [`scan`].
#[derive(Clone, Copy)]
pub(super) struct Scanned {
    /// Offset in the scanned buffer.
    pub at: usize,
    pub ch: Ch,
}

/// Walk the nodes written back to back in `buf` (an eraseblock or its
/// tail), skipping padding. The walk ends at empty space, at the first
/// damaged node (a write cut short by power loss) or at garbage.
pub(super) fn scan(buf: &[u8]) -> Vec<Scanned> {
    let mut nodes = Vec::new();
    let mut at = 0usize;
    while let Some(rest) = buf.get(at..).filter(|r| r.len() >= ALIGN) {
        if le32(rest, 0) != NODE_MAGIC {
            // Runs of padding bytes fill gaps shorter than a padding node.
            let pad = rest.iter().take_while(|&&b| b == PADDING_BYTE).count();
            if pad == 0 || !pad.is_multiple_of(ALIGN) {
                break;
            }
            at += pad;
            continue;
        }
        let Some(ch) = check_node(rest) else { break };
        let mut step = (ch.len as usize).next_multiple_of(ALIGN);
        if ch.node_type == NODE_PAD {
            if (ch.len as usize) < PAD_NODE_SZ {
                break;
            }
            step = PAD_NODE_SZ.saturating_add(le32(rest, 24) as usize);
            if !step.is_multiple_of(ALIGN) {
                break;
            }
        } else {
            nodes.push(Scanned { at, ch });
        }
        at = at.saturating_add(step);
    }
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut v = NODE_MAGIC.to_le_bytes().to_vec();
        v.extend_from_slice(&[0; 4]);
        v.extend_from_slice(&7u64.to_le_bytes());
        v.extend_from_slice(&((CH_SZ + body.len()) as u32).to_le_bytes());
        v.extend_from_slice(&[ty, 0, 0, 0]);
        v.extend_from_slice(body);
        let sum = crc(&v[8..]);
        v[4..8].copy_from_slice(&sum.to_le_bytes());
        v
    }

    #[test]
    fn name_hashes() {
        // Pairs found by search that collide under R5; the fixtures of
        // tests/ubifs.rs hold files with these names.
        assert_eq!(name_hash(0, b"c-vwouoge"), 0x0896_923b);
        assert_eq!(name_hash(0, b"c-ecn9i6s"), 0x0896_923b);
        assert_eq!(name_hash(0, b"c-mp6iwx5"), name_hash(0, b"c-97zrogw"));
        // Bytes are signed: a high byte subtracts.
        assert_ne!(name_hash(0, b"\xff"), name_hash(0, b"\x7f"));
        assert_eq!(
            name_hash(0, b"\xff"),
            (0xffff_ffefu32.wrapping_mul(11)) & KEY_VALUE_MASK
        );
        // The test hash is the first four bytes; 0..=2 are reserved.
        assert_eq!(
            name_hash(1, b"sameA"),
            u32::from_le_bytes(*b"same") & KEY_VALUE_MASK
        );
        assert_eq!(name_hash(1, b"ab"), 0x6261);
        assert_eq!(name_hash(1, b"\x01"), 4);
        assert_eq!(name_hash(0, b""), 3);
    }

    #[test]
    fn keys_order_like_the_index() {
        let ino = key(5, KEY_INO, 0);
        let data = key(5, KEY_DATA, 9);
        let dent = key(5, KEY_DENT, 3);
        let next = key(6, KEY_INO, 0);
        assert!(ino < data && data < dent && dent < next);
        assert_eq!(
            (key_inum(data), key_type(data), key_value(data)),
            (5, KEY_DATA, 9)
        );
        let mut raw = [0u8; 16];
        raw[..4].copy_from_slice(&5u32.to_le_bytes());
        raw[4..8].copy_from_slice(&((KEY_DENT << 29) | 3).to_le_bytes());
        assert_eq!(key_at(&raw, 0), dent);
        assert_eq!(inode_span(5), (ino, next - 1));
        assert_eq!(type_span(5, KEY_DATA).0, key(5, KEY_DATA, 0));
    }

    #[test]
    fn scan_skips_padding_and_stops_at_damage() {
        let a = node(NODE_REF, &[1; 40]);
        let b = node(NODE_CS, &[2; 8]);
        let mut buf = a.clone();
        // A padding node covering 104 bytes in all.
        buf.extend_from_slice(&node(NODE_PAD, &76u32.to_le_bytes()));
        buf.extend_from_slice(&[0; 76]);
        // Padding bytes, then a node whose length is not a multiple of 8.
        buf.extend_from_slice(&[PADDING_BYTE; 16]);
        let c = node(NODE_ORPH, &[3; 13]);
        buf.extend_from_slice(&c);
        buf.extend_from_slice(&[0; 3]);
        let b_at = buf.len();
        buf.extend_from_slice(&b);
        let end = buf.len();
        buf.extend_from_slice(&[0xff; 64]);
        let found: Vec<_> = scan(&buf).iter().map(|n| (n.at, n.ch.node_type)).collect();
        assert_eq!(found, [(0, NODE_REF), (184, NODE_ORPH), (b_at, NODE_CS)]);
        assert_eq!(scan(&buf)[0].ch.sqnum, 7);

        // A node after empty space is not reached; a damaged node ends
        // the walk; so does a truncated one.
        let mut later = buf.clone();
        later.extend_from_slice(&a);
        assert_eq!(scan(&later).len(), 3);
        let mut bad = buf.clone();
        bad[b_at + 30] ^= 1;
        assert_eq!(scan(&bad).len(), 2);
        assert_eq!(scan(&buf[..end - 1]).len(), 2);
        assert!(scan(&[]).is_empty());
        assert!(check_node(&a[..a.len() - 1]).is_none());
        let mut short = node(NODE_CS, &[]);
        short[16] = 8;
        assert!(check_node(&short).is_none());
    }
}
