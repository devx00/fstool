//! Metadata resource of one image: the security descriptors followed by
//! the directory entry tree.

use super::resource::{bytes, invalid, le16, le32, le64};
use crate::Result;
use std::collections::{HashMap, HashSet};

pub(super) const ATTR_READONLY: u32 = 0x1;
pub(super) const ATTR_DIRECTORY: u32 = 0x10;
pub(super) const ATTR_REPARSE_POINT: u32 = 0x400;
pub(super) const ATTR_ENCRYPTED: u32 = 0x4000;

pub(super) const REPARSE_TAG_MOUNT_POINT: u32 = 0xa000_0003;
pub(super) const REPARSE_TAG_SYMLINK: u32 = 0xa000_000c;

const DENTRY_FIXED: usize = 102;
const STREAM_FIXED: usize = 38;

const TAG_OBJECT_ID: u32 = 0x0000_0001;
const TAG_XATTRS: u32 = 0x0000_0002;
const TAG_UNIX_DATA: u32 = 0x337d_d873;
const TAG_LINUX_XATTRS_OLD: u32 = 0x337d_d874;

pub(super) const ZERO_HASH: [u8; 20] = [0; 20];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamKind {
    Data,
    Reparse,
}

#[derive(Debug, Clone)]
pub(super) struct Stream {
    pub kind: StreamKind,
    /// Empty for the unnamed stream.
    pub name: String,
    pub hash: [u8; 20],
}

/// UNIX metadata wimlib stores with `--unix-data`.
#[derive(Debug, Clone, Copy)]
pub(super) struct UnixData {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub rdev: u32,
}

/// Name and value of an extended attribute.
pub(super) type Xattr = (Box<[u8]>, Box<[u8]>);

/// Rarely present per-file metadata.
#[derive(Debug, Default)]
pub(super) struct Extra {
    /// Raw UTF-16LE short (8.3) name.
    pub short_name: Option<Box<[u8]>>,
    pub object_id: Option<Box<[u8]>>,
    pub unix: Option<UnixData>,
    /// Extended attributes (Linux xattrs or Windows EAs): name, value.
    pub xattrs: Vec<Xattr>,
}

#[derive(Debug)]
pub(super) struct Node {
    pub name: String,
    pub attributes: u32,
    pub security_id: i32,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub reparse_tag: u32,
    pub rp_reserved: u16,
    pub hard_link_group: u64,
    /// Index of the first node of this node's hard link group (itself when
    /// not hard linked): the inode identity within the image.
    pub leader: u32,
    pub nlink: u32,
    /// Children are contiguous: first index and count.
    pub children: (u32, u32),
    pub streams: Vec<Stream>,
    pub extra: Option<Box<Extra>>,
    subdir_offset: u64,
}

impl Node {
    pub(super) fn is_dir(&self) -> bool {
        self.attributes & (ATTR_DIRECTORY | ATTR_REPARSE_POINT) == ATTR_DIRECTORY
    }

    pub(super) fn is_link(&self) -> bool {
        self.attributes & ATTR_REPARSE_POINT != 0
            && matches!(
                self.reparse_tag,
                REPARSE_TAG_SYMLINK | REPARSE_TAG_MOUNT_POINT
            )
    }

    pub(super) fn stream(&self, kind: StreamKind, name: &str) -> Option<&Stream> {
        self.streams
            .iter()
            .find(|s| s.kind == kind && s.name == name)
    }
}

pub(super) struct Image {
    pub nodes: Vec<Node>,
    /// The security data region and the (offset, length) of each
    /// descriptor within it.
    security: Vec<u8>,
    descriptors: Vec<(u32, u32)>,
}

impl Image {
    pub(super) fn descriptor(&self, id: i32) -> Option<&[u8]> {
        let &(off, len) = self.descriptors.get(usize::try_from(id).ok()?)?;
        self.security
            .get(off as usize..(off as usize).checked_add(len as usize)?)
    }

    pub(super) fn children(&self, node: &Node) -> &[Node] {
        let (first, count) = node.children;
        self.nodes
            .get(first as usize..first as usize + count as usize)
            .unwrap_or(&[])
    }
}

fn align8(v: u64) -> Option<u64> {
    v.checked_add(7).map(|v| v & !7)
}

fn utf16(raw: &[u8]) -> String {
    char::decode_utf16(
        raw.chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]])),
    )
    .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
    .collect()
}

/// File names become path components, so separators and NULs in them are
/// replaced.
fn component(raw: &[u8]) -> String {
    utf16(raw)
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect()
}

fn slice(buf: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    off.checked_add(len)
        .and_then(|end| buf.get(off..end))
        .ok_or_else(|| invalid("metadata structure extends past its resource"))
}

fn parse_tagged(mut items: &[u8], extra: &mut Extra) {
    while items.len() >= 8 {
        let tag = u32::from_le_bytes([items[0], items[1], items[2], items[3]]);
        let len = u32::from_le_bytes([items[4], items[5], items[6], items[7]]) as usize;
        let Some(data) = items.get(8..8 + len) else {
            return;
        };
        match tag {
            TAG_OBJECT_ID if len >= 16 => extra.object_id = Some(data.into()),
            TAG_UNIX_DATA if len >= 16 => {
                let f =
                    |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
                extra.unix = Some(UnixData {
                    uid: f(0),
                    gid: f(4),
                    mode: f(8),
                    rdev: f(12),
                });
            }
            // value_len u16, name_len u8, flags u8, name, NUL, value
            TAG_XATTRS => {
                let mut d = data;
                while d.len() >= 4 {
                    let value_len = usize::from(u16::from_le_bytes([d[0], d[1]]));
                    let name_len = usize::from(d[2]);
                    let Some(name) = d.get(4..4 + name_len) else {
                        break;
                    };
                    let value_at = 4 + name_len + 1;
                    let Some(value) = d.get(value_at..value_at + value_len) else {
                        break;
                    };
                    extra.xattrs.push((name.into(), value.into()));
                    d = &d[value_at + value_len..];
                }
            }
            // name_len u16, reserved u16, value_len u32, name, value,
            // padded to 4 bytes
            TAG_LINUX_XATTRS_OLD => {
                let mut d = data;
                while d.len() >= 8 {
                    let name_len = usize::from(u16::from_le_bytes([d[0], d[1]]));
                    let value_len = u32::from_le_bytes([d[4], d[5], d[6], d[7]]) as usize;
                    let Some(name) = d.get(8..8 + name_len) else {
                        break;
                    };
                    let Some(value) = (8 + name_len)
                        .checked_add(value_len)
                        .and_then(|end| d.get(8 + name_len..end))
                    else {
                        break;
                    };
                    extra.xattrs.push((name.into(), value.into()));
                    let used = (8 + name_len + value_len + 3) & !3;
                    d = d.get(used..).unwrap_or(&[]);
                }
            }
            _ => {}
        }
        let Some(next) = len
            .checked_add(7)
            .map(|v| (v & !7) + 8)
            .and_then(|n| items.get(n..))
        else {
            return;
        };
        items = next;
    }
}

/// Parse the directory entry at `off`. Returns the node and the offset of
/// the entry that follows it and its extra stream entries, or `None` at
/// the end-of-directory marker.
fn parse_dentry(buf: &[u8], off: u64) -> Result<Option<(Node, u64)>> {
    let start = usize::try_from(off).map_err(|_| invalid("directory entry offset out of range"))?;
    let length = le64(buf, start)?;
    if length <= 8 {
        return Ok(None);
    }
    let length = usize::try_from(length)
        .ok()
        .filter(|&l| l >= DENTRY_FIXED)
        .ok_or_else(|| invalid("directory entry length out of range"))?;
    let d = slice(buf, start, length)?;
    let attributes = le32(d, 8)?;
    let name_len = usize::from(le16(d, 100)?);
    let short_len = usize::from(le16(d, 98)?);
    if name_len & 1 == 1 || short_len & 1 == 1 {
        return Err(invalid("odd file name length"));
    }
    let mut at = DENTRY_FIXED;
    let name = slice(d, at, name_len)?;
    if name_len != 0 {
        at += name_len + 2;
    }
    let short = slice(d, at, short_len)?;
    if short_len != 0 {
        at += short_len + 2;
    }
    let mut extra = Extra::default();
    if short_len != 0 {
        extra.short_name = Some(short.into());
    }
    if let Some(items) = d.get((at + 7) & !7..) {
        parse_tagged(items, &mut extra);
    }
    let has_extra = extra.short_name.is_some()
        || extra.object_id.is_some()
        || extra.unix.is_some()
        || !extra.xattrs.is_empty();

    // Stream 0 is the hash in the entry itself; the extra stream entries
    // follow the (8-byte aligned) entry.
    let mut raw_streams: Vec<(String, [u8; 20])> = vec![(String::new(), bytes(d, 64)?)];
    let mut next = align8(length as u64)
        .and_then(|l| off.checked_add(l))
        .ok_or_else(|| invalid("directory entry offset out of range"))?;
    for _ in 0..le16(d, 96)? {
        let s_start =
            usize::try_from(next).map_err(|_| invalid("stream entry offset out of range"))?;
        let s_len = align8(le64(buf, s_start)?)
            .and_then(|l| usize::try_from(l).ok())
            .filter(|&l| l >= STREAM_FIXED)
            .ok_or_else(|| invalid("stream entry length out of range"))?;
        let s = slice(buf, s_start, s_len)?;
        let n = usize::from(le16(s, 36)?);
        if n & 1 == 1 {
            return Err(invalid("odd stream name length"));
        }
        raw_streams.push((utf16(slice(s, STREAM_FIXED, n)?), bytes(s, 16)?));
        next = next
            .checked_add(s_len as u64)
            .ok_or_else(|| invalid("stream entry offset out of range"))?;
    }

    // Named streams are data streams. Of the unnamed ones, the first is the
    // reparse data when the file is a reparse point and the next the file's
    // contents; an all-zero hash in the entry itself means "no stream"
    // there. An EFS-encrypted file has its raw encrypted data in stream 0.
    let mut streams = Vec::with_capacity(raw_streams.len());
    let reparse_point = attributes & ATTR_REPARSE_POINT != 0;
    let (mut have_reparse, mut have_data) = (false, false);
    let encrypted = attributes & ATTR_ENCRYPTED != 0;
    for (i, (name, hash)) in raw_streams.into_iter().enumerate() {
        let kind = if !name.is_empty() {
            StreamKind::Data
        } else if encrypted {
            if i != 0 || have_data {
                continue;
            }
            have_data = true;
            StreamKind::Data
        } else if i == 0 && hash == ZERO_HASH {
            continue;
        } else if reparse_point && !have_reparse {
            have_reparse = true;
            StreamKind::Reparse
        } else if !have_data {
            have_data = true;
            StreamKind::Data
        } else {
            continue;
        };
        streams.push(Stream { kind, name, hash });
    }

    let node = Node {
        name: component(name),
        attributes,
        security_id: le32(d, 12)? as i32,
        creation_time: le64(d, 40)?,
        last_access_time: le64(d, 48)?,
        last_write_time: le64(d, 56)?,
        reparse_tag: if reparse_point { le32(d, 88)? } else { 0 },
        rp_reserved: if reparse_point { le16(d, 92)? } else { 0 },
        hard_link_group: if reparse_point { 0 } else { le64(d, 88)? },
        leader: 0,
        nlink: 1,
        children: (0, 0),
        streams,
        extra: has_extra.then(|| Box::new(extra)),
        subdir_offset: le64(d, 16)?,
    };
    Ok(Some((node, next)))
}

/// Parse a whole metadata resource.
pub(super) fn parse(buf: &[u8]) -> Result<Image> {
    // Security data: total length, entry count, the size of each
    // descriptor, then the descriptors back to back.
    let mut total = u64::from(le32(buf, 0)?);
    let count = le32(buf, 4)? as usize;
    if total == 0 {
        total = 8;
    }
    let sizes_end = count
        .checked_mul(8)
        .and_then(|n| n.checked_add(8))
        .filter(|&n| n as u64 <= total && n <= buf.len())
        .ok_or_else(|| invalid("security data is malformed"))?;
    let security_len = usize::try_from(total)
        .ok()
        .filter(|&t| t <= buf.len())
        .ok_or_else(|| invalid("security data exceeds the metadata resource"))?;
    let mut descriptors = Vec::with_capacity(count);
    let mut at = sizes_end as u64;
    for i in 0..count {
        let size = le64(buf, 8 + i * 8)?;
        let end = at
            .checked_add(size)
            .filter(|&e| e <= total)
            .ok_or_else(|| invalid("security descriptor exceeds the security data"))?;
        descriptors.push((at as u32, size as u32));
        at = end;
    }
    let security = buf[..security_len].to_vec();

    let root_off = align8(total).ok_or_else(|| invalid("security data is malformed"))?;
    let mut nodes = Vec::new();
    // Every entry may be parsed once, which bounds the tree by the size of
    // the resource and rules out directory loops.
    let mut seen = HashSet::new();
    seen.insert(root_off);
    match parse_dentry(buf, root_off)? {
        Some((mut root, _)) => {
            root.name.clear();
            root.attributes |= ATTR_DIRECTORY;
            root.attributes &= !ATTR_REPARSE_POINT;
            nodes.push(root);
        }
        None => return Err(invalid("image has no root directory entry")),
    }
    let mut next_dir = 0;
    while let Some(dir) = nodes.get(next_dir) {
        let mut off = dir.subdir_offset;
        let is_dir = dir.is_dir();
        let first = nodes.len();
        if is_dir && off != 0 {
            while let Some((node, next)) = parse_dentry(buf, off)? {
                if !seen.insert(off) {
                    return Err(invalid("directory entries overlap or form a loop"));
                }
                off = next;
                if !matches!(node.name.as_str(), "" | "." | "..") {
                    nodes.push(node);
                }
            }
        }
        let count = nodes.len() - first;
        if u32::try_from(nodes.len()).is_err() {
            return Err(invalid("too many directory entries"));
        }
        // Sorted children make lookups a binary search and listings stable.
        nodes[first..].sort_by(|a, b| a.name.cmp(&b.name));
        nodes[next_dir].children = (first as u32, count as u32);
        next_dir += 1;
    }

    // Hard links: non-directories sharing a non-zero group id are one file.
    let mut groups: HashMap<u64, u32> = HashMap::new();
    for i in 0..nodes.len() {
        let n = &nodes[i];
        let mut leader = i as u32;
        if n.hard_link_group != 0 && n.attributes & ATTR_DIRECTORY == 0 {
            leader = *groups.entry(n.hard_link_group).or_insert(leader);
        }
        nodes[i].leader = leader;
        if leader as usize != i {
            nodes[leader as usize].nlink += 1;
        }
    }
    for i in 0..nodes.len() {
        let leader = nodes[i].leader as usize;
        if leader != i {
            nodes[i].nlink = nodes[leader].nlink;
        } else if nodes[i].is_dir() {
            let (first, count) = nodes[i].children;
            let subdirs = nodes[first as usize..(first + count) as usize]
                .iter()
                .filter(|c| c.is_dir())
                .count();
            nodes[i].nlink = 2 + subdirs as u32;
        }
    }
    Ok(Image {
        nodes,
        security,
        descriptors,
    })
}
