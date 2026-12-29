//! Checksummed Btrfs tree blocks and bounded key-range walks.

use super::csum::Checksum;
use super::volume::{Chunk, DATA, METADATA, SYSTEM, Volume};
use super::{invalid, le16, le32, le64, unsupported};
use crate::Result;
use crate::block::BlockDevice;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const HEADER: usize = 101;
const ITEM: usize = 25;
const KEY_PTR: usize = 33;
const CHUNK_ITEM: u8 = 228;
const CSUM_OBJECTID: u64 = u64::MAX - 9;
const SYSTEM_ARRAY: usize = 811;
/// Verified tree blocks kept resident, in bytes.
const CACHE_BYTES: usize = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key(pub u64, pub u8, pub u64);

impl Key {
    /// Decode a 17-byte disk key; `None` if `b` is shorter.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let b = b.first_chunk::<17>()?;
        Some(Self(le64(b, 0), b[8], le64(b, 9)))
    }
}

/// The root block of one tree.
#[derive(Clone, Copy)]
pub(super) struct Root {
    pub addr: u64,
    pub level: u8,
    /// `u64::MAX` means no expected generation is available for this root.
    pub generation: u64,
}

/// What a block must look like to be accepted at its place in a tree.
struct Expect {
    root: Root,
    /// The key the parent points at; equals the block's first key.
    first: Option<Key>,
    /// Exclusive upper bound inherited from the ancestors.
    below: Option<Key>,
}

pub(super) struct Trees {
    pub sector: u32,
    pub node: u32,
    pub volume: Volume,
    csum: Checksum,
    fsid: [u8; 16],
    cache: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
    logs: Mutex<HashMap<u64, LogOverlay>>,
}

#[derive(Clone)]
struct LogOverlay {
    items: std::collections::BTreeMap<Key, Vec<u8>>,
    dir_ranges: Vec<(u64, u64, u64)>,
    extent_ranges: Vec<(u64, u64, u64)>,
    inode_sizes: HashMap<u64, u64>,
}

impl Trees {
    /// Build the bootstrap chunk map from the superblock's system chunk
    /// array. [`Trees::load_chunks`] completes it once every member
    /// device has been added.
    pub fn new(sb: &[u8; 4096], csum: Checksum, fsid: [u8; 16], devid: u64) -> Result<Self> {
        let mut trees = Self {
            sector: le32(sb, 144),
            node: le32(sb, 148),
            volume: Volume::new(devid),
            csum,
            fsid,
            cache: Mutex::new(HashMap::new()),
            logs: Mutex::new(HashMap::new()),
        };
        if !trees.sector.is_power_of_two()
            || !trees.node.is_power_of_two()
            || !(512..=65536).contains(&trees.sector)
            || !(trees.sector.max(4096)..=65536).contains(&trees.node)
        {
            return Err(invalid("invalid sector or node size"));
        }
        let n = le32(sb, 160) as usize;
        if n == 0 || n > 2048 {
            return Err(invalid("invalid system chunk array size"));
        }
        let mut bytes = &sb[SYSTEM_ARRAY..SYSTEM_ARRAY + n];
        while !bytes.is_empty() {
            let truncated = || invalid("truncated system chunk");
            let key = Key::decode(bytes).ok_or_else(truncated)?;
            let body = bytes.get(17..).ok_or_else(truncated)?;
            if body.len() < 48 {
                return Err(truncated());
            }
            let len = 48 + usize::from(le16(body, 44)) * 32;
            if key.0 != 256 || key.1 != CHUNK_ITEM {
                return Err(invalid("invalid system chunk"));
            }
            let chunk = Chunk::decode(body.get(..len).ok_or_else(truncated)?)?;
            if chunk.kind() & SYSTEM == 0 {
                return Err(invalid("non-system chunk in bootstrap map"));
            }
            trees.volume.insert(key.2, chunk)?;
            bytes = &body[len..];
        }
        Ok(trees)
    }

    /// Replace the bootstrap map with every mapping in the chunk tree.
    pub fn load_chunks(&mut self, dev: &mut dyn BlockDevice, root: Root) -> Result<()> {
        let mut chunks = Vec::new();
        self.walk(
            dev,
            root,
            Key(256, CHUNK_ITEM, 0),
            Key(256, CHUNK_ITEM, u64::MAX),
            &mut |key, item| {
                if chunks.len() >= 1 << 20 {
                    return Err(unsupported("more than a million chunks"));
                }
                chunks.push((key.2, Chunk::decode(item)?));
                Ok(true)
            },
        )?;
        self.volume.replace_chunks(chunks)
    }

    /// Read file data at a logical address.
    pub fn read_data(&self, dev: &mut dyn BlockDevice, addr: u64, buf: &mut [u8]) -> Result<()> {
        self.volume.read(dev, addr, buf, DATA, 0)
    }
    /// Read data and verify every covered sector against the checksum tree.
    pub fn read_checked_data(
        &self,
        dev: &mut dyn BlockDevice,
        csum_root: Root,
        addr: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let sector = u64::from(self.sector);
        let end = addr
            .checked_add(buf.len() as u64)
            .ok_or_else(|| invalid("data range overflow"))?;
        let mut logical = addr / sector * sector;
        let mut output = 0usize;
        while logical < end {
            let mut block = vec![0; self.sector as usize];
            self.volume.read(dev, logical, &mut block, DATA, 0)?;
            let (key, sums) = self
                .last(
                    dev,
                    csum_root,
                    Key(CSUM_OBJECTID, 128, 0),
                    Key(CSUM_OBJECTID, 128, logical),
                )?
                .ok_or_else(|| invalid("missing data checksum"))?;
            let width = self.csum.size();
            let delta = logical
                .checked_sub(key.2)
                .ok_or_else(|| invalid("invalid checksum range"))?;
            if !delta.is_multiple_of(sector) {
                return Err(invalid("unaligned checksum range"));
            }
            let index =
                usize::try_from(delta / sector).map_err(|_| invalid("checksum index overflow"))?;
            let off = index
                .checked_mul(width)
                .ok_or_else(|| invalid("checksum index overflow"))?;
            let expected = sums
                .get(off..off + width)
                .ok_or_else(|| invalid("missing data checksum"))?;
            if !self.csum.data_matches(expected, &block) {
                return Err(invalid("data checksum mismatch"));
            }
            let from = addr.max(logical);
            let sector_end = logical
                .checked_add(sector)
                .ok_or_else(|| invalid("data sector overflow"))?;
            let to = end.min(sector_end);
            let n = usize::try_from(to - from).map_err(|_| invalid("data range overflow"))?;
            let skip =
                usize::try_from(from - logical).map_err(|_| invalid("data offset overflow"))?;
            buf[output..output + n].copy_from_slice(&block[skip..skip + n]);
            output += n;
            logical = sector_end;
        }
        Ok(())
    }
    /// Read a validated per-subvolume log tree into a bounded overlay.
    pub fn install_log(
        &self,
        dev: &mut dyn BlockDevice,
        committed_addr: u64,
        log: Root,
    ) -> Result<()> {
        let mut items = std::collections::BTreeMap::new();
        let mut bytes = 0usize;
        self.walk_base(
            dev,
            log,
            Key(0, 0, 0),
            Key(u64::MAX, u8::MAX, u64::MAX),
            &mut |key, item| {
                bytes = bytes
                    .checked_add(item.len())
                    .ok_or_else(|| unsupported("tree log too large"))?;
                if items.len() >= 1_000_000 || bytes > 64 << 20 {
                    return Err(unsupported("tree log exceeds replay limits"));
                }
                items.insert(key, item.to_vec());
                Ok(true)
            },
        )?;
        let inode_refs: Vec<_> = items
            .iter()
            .filter(|(key, _)| key.1 == 12)
            .map(|(key, item)| (*key, item.clone()))
            .collect();
        for (key, item) in inode_refs {
            if item.len() < 10 {
                return Err(invalid("short tree-log inode reference"));
            }
            let index = le64(&item, 0);
            let name_len = usize::from(le16(&item, 8));
            let name = item
                .get(10..10 + name_len)
                .filter(|_| name_len > 0 && name_len <= 255)
                .ok_or_else(|| invalid("invalid tree-log inode reference name"))?;
            let inode = items
                .get(&Key(key.0, 1, 0))
                .ok_or_else(|| invalid("tree-log inode reference lacks inode item"))?;
            if inode.len() < 160 {
                return Err(invalid("short tree-log inode item"));
            }
            let mode = le32(inode, 52) & 0o170000;
            let file_type = match mode {
                0o100000 => 1,
                0o040000 => 2,
                0o020000 => 3,
                0o060000 => 4,
                0o010000 => 5,
                0o140000 => 6,
                0o120000 => 7,
                _ => return Err(invalid("invalid tree-log inode mode")),
            };
            let mut dir_item = Vec::with_capacity(30 + name_len);
            dir_item.extend_from_slice(&key.0.to_le_bytes());
            dir_item.push(1);
            dir_item.extend_from_slice(&0u64.to_le_bytes());
            dir_item.extend_from_slice(&0u64.to_le_bytes());
            dir_item.extend_from_slice(&0u16.to_le_bytes());
            dir_item.extend_from_slice(&(name_len as u16).to_le_bytes());
            dir_item.push(file_type);
            dir_item.extend_from_slice(name);
            items.entry(Key(key.2, 96, index)).or_insert(dir_item);
        }
        let mut overlay = LogOverlay {
            items,
            dir_ranges: Vec::new(),
            extent_ranges: Vec::new(),
            inode_sizes: HashMap::new(),
        };
        for (&key, item) in &overlay.items {
            if key.1 == 1 {
                if item.len() < 160 {
                    return Err(invalid("short tree-log inode item"));
                }
                overlay.inode_sizes.insert(key.0, le64(item, 16));
            } else if key.1 == 72 {
                if item.len() < 8 {
                    return Err(invalid("short tree-log directory range"));
                }
                let end = le64(item, 0);
                if end < key.2 {
                    return Err(invalid("invalid tree-log directory range"));
                }
                overlay.dir_ranges.push((key.0, key.2, end));
            } else if key.1 == 84 || key.1 == 96 {
                super::entries(item, |_, _, _| Ok(()))?;
            } else if key.1 == 108 {
                overlay
                    .extent_ranges
                    .push((key.0, key.2, logged_extent_end(key.2, item)?));
            }
        }
        self.logs
            .lock()
            .map_err(|_| invalid("tree-log overlay lock poisoned"))?
            .insert(committed_addr, overlay);
        Ok(())
    }

    fn walk_base(
        &self,
        dev: &mut dyn BlockDevice,
        root: Root,
        lo: Key,
        hi: Key,
        visit: &mut dyn FnMut(Key, &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let expect = Expect {
            root,
            first: None,
            below: None,
        };
        self.descend(dev, &expect, lo, hi, visit).map(|_| ())
    }

    /// Fetch a tree block, trying every copy until one passes its
    /// checksum and header checks.
    fn block(&self, dev: &mut dyn BlockDevice, expect: &Expect) -> Result<Arc<Vec<u8>>> {
        let root = expect.root;
        if root.level > 7 || !root.addr.is_multiple_of(u64::from(self.sector)) {
            return Err(invalid("invalid tree level or block alignment"));
        }
        let cached = self
            .cache
            .lock()
            .ok()
            .and_then(|c| c.get(&root.addr).cloned());
        let buf = match cached {
            Some(buf) => buf,
            None => {
                let mut buf = vec![0; self.node as usize];
                let mut found = false;
                let mut error = invalid("tree block checksum, fsid or address mismatch");
                for attempt in 0..self.volume.copies(root.addr) {
                    match self
                        .volume
                        .read(dev, root.addr, &mut buf, SYSTEM | METADATA, attempt)
                    {
                        Ok(()) => {
                            if self.csum.verify(&buf)
                                && buf[32..48] == self.fsid
                                && le64(&buf, 48) == root.addr
                            {
                                found = true;
                                break;
                            }
                        }
                        Err(e) => error = e,
                    }
                }
                if !found {
                    return Err(error);
                }
                let buf = Arc::new(buf);
                if let Ok(mut cache) = self.cache.lock() {
                    if cache.len() >= CACHE_BYTES / self.node as usize {
                        cache.clear();
                    }
                    cache.insert(root.addr, Arc::clone(&buf));
                }
                buf
            }
        };
        if (root.generation != u64::MAX && le64(&buf, 80) != root.generation)
            || buf[100] != root.level
        {
            return Err(invalid(&format!(
                "tree block generation or level mismatch at {}: expected {}/{}, found {}/{}",
                root.addr,
                root.generation,
                root.level,
                le64(&buf, 80),
                buf[100]
            )));
        }
        Ok(buf)
    }

    /// The payload of the item stored under exactly `key`.
    pub fn item(&self, dev: &mut dyn BlockDevice, root: Root, key: Key) -> Result<Option<Vec<u8>>> {
        let mut found = None;
        self.walk(dev, root, key, key, &mut |_, b| {
            found = Some(b.to_vec());
            Ok(false)
        })?;
        Ok(found)
    }

    /// The last item whose key is in `lo..=hi`.
    pub fn last(
        &self,
        dev: &mut dyn BlockDevice,
        root: Root,
        lo: Key,
        hi: Key,
    ) -> Result<Option<(Key, Vec<u8>)>> {
        let mut found = None;
        self.walk(dev, root, lo, hi, &mut |key, item| {
            found = Some((key, item.to_vec()));
            Ok(true)
        })?;
        Ok(found)
    }

    /// Visit effective items in the committed tree plus the validated log.
    pub fn walk(
        &self,
        dev: &mut dyn BlockDevice,
        root: Root,
        lo: Key,
        hi: Key,
        visit: &mut dyn FnMut(Key, &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let Some(overlay) = self
            .logs
            .lock()
            .map_err(|_| invalid("tree-log overlay lock poisoned"))?
            .get(&root.addr)
            .cloned()
        else {
            return self.walk_base(dev, root, lo, hi, visit);
        };
        let mut effective = std::collections::BTreeMap::new();
        self.walk_base(dev, root, lo, hi, &mut |key, item| {
            effective.insert(key, item.to_vec());
            Ok(true)
        })?;
        let old_extents: Vec<_> = effective
            .iter()
            .filter(|(key, _)| key.1 == 108 && !overlay.items.contains_key(key))
            .map(|(key, item)| (*key, item.clone()))
            .collect();
        for (key, item) in old_extents {
            effective.remove(&key);
            let end = logged_extent_end(key.2, &item)?;
            let mut segments = vec![(key.2, end)];
            let mut cuts: Vec<(u64, u64)> = overlay
                .extent_ranges
                .iter()
                .filter(|(ino, _, _)| *ino == key.0)
                .map(|(_, start, stop)| (*start, *stop))
                .collect();
            if let Some(size) = overlay.inode_sizes.get(&key.0) {
                cuts.push((*size, u64::MAX));
            }
            for (start, stop) in cuts {
                segments = segments
                    .into_iter()
                    .flat_map(|(from, to)| {
                        if start >= to || stop <= from {
                            vec![(from, to)]
                        } else {
                            let mut keep = Vec::with_capacity(2);
                            if from < start {
                                keep.push((from, start));
                            }
                            if stop < to {
                                keep.push((stop, to));
                            }
                            keep
                        }
                    })
                    .collect();
            }
            for (from, to) in segments {
                if from < to {
                    let (trimmed_key, trimmed) = trim_extent(key, &item, from, to)?;
                    if trimmed_key >= lo && trimmed_key <= hi {
                        effective.insert(trimmed_key, trimmed);
                    }
                }
            }
        }
        for (&key, item) in &overlay.items {
            if key >= lo && key <= hi {
                effective.insert(key, item.clone());
            }
        }
        effective.retain(|key, _| {
            !overlay.dir_ranges.iter().any(|(dir, start, end)| {
                key.1 == 96 && *dir == key.0 && (*start..=*end).contains(&key.2)
            }) || overlay.items.contains_key(key)
        });
        for (key, item) in effective {
            if !visit(key, &item)? {
                break;
            }
        }
        Ok(())
    }

    // Recursion depth is bounded by the level, at most 7. The first-key
    // and upper-bound checks give sibling subtrees disjoint key ranges,
    // so no block is visited twice and a walk ends.
    fn descend(
        &self,
        dev: &mut dyn BlockDevice,
        expect: &Expect,
        lo: Key,
        hi: Key,
        visit: &mut dyn FnMut(Key, &[u8]) -> Result<bool>,
    ) -> Result<bool> {
        let buf = self.block(dev, expect)?;
        let node = Node::parse(&buf, expect)?;
        for i in 0..node.count {
            let key = node.key(i)?;
            if key > hi {
                break;
            }
            if node.leaf {
                if key >= lo && !visit(key, node.payload(i))? {
                    return Ok(false);
                }
            } else if (i + 1 == node.count || node.key(i + 1)? > lo)
                && !self.descend(dev, &node.child(i)?, lo, hi, visit)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn logged_extent_end(start: u64, item: &[u8]) -> Result<u64> {
    if item.len() < 21 {
        return Err(invalid("short tree-log extent"));
    }
    let len = match item[20] {
        0 => le64(item, 8),
        1 | 2 if item.len() >= 53 => le64(item, 45),
        _ => return Err(invalid("invalid tree-log extent")),
    };
    start
        .checked_add(len)
        .filter(|end| *end > start)
        .ok_or_else(|| invalid("invalid tree-log extent range"))
}

fn trim_extent(key: Key, item: &[u8], start: u64, end: u64) -> Result<(Key, Vec<u8>)> {
    let old_end = logged_extent_end(key.2, item)?;
    if start < key.2 || end > old_end || start >= end {
        return Err(invalid("invalid tree-log extent split"));
    }
    let delta = start - key.2;
    let len = end - start;
    let mut trimmed = item.to_vec();
    match item[20] {
        0 if item[16] == 0 => {
            let from = 21usize
                .checked_add(
                    usize::try_from(delta).map_err(|_| invalid("inline extent offset overflow"))?,
                )
                .ok_or_else(|| invalid("inline extent offset overflow"))?;
            let to = from
                .checked_add(
                    usize::try_from(len).map_err(|_| invalid("inline extent length overflow"))?,
                )
                .ok_or_else(|| invalid("inline extent length overflow"))?;
            let payload = item
                .get(from..to)
                .ok_or_else(|| invalid("short inline extent data"))?;
            trimmed.truncate(21);
            trimmed[8..16].copy_from_slice(&len.to_le_bytes());
            trimmed.extend_from_slice(payload);
        }
        0 => {
            return Err(unsupported(
                "cannot split compressed inline tree-log extent",
            ));
        }
        1 | 2 if item.len() >= 53 => {
            let extent_offset = le64(item, 37)
                .checked_add(delta)
                .ok_or_else(|| invalid("extent offset overflow"))?;
            trimmed[37..45].copy_from_slice(&extent_offset.to_le_bytes());
            trimmed[45..53].copy_from_slice(&len.to_le_bytes());
        }
        _ => return Err(invalid("invalid tree-log extent split")),
    }
    Ok((Key(key.0, key.1, start), trimmed))
}

/// A tree block whose entry table has been validated.
struct Node<'a> {
    buf: &'a [u8],
    leaf: bool,
    count: usize,
    level: u8,
    below: Option<Key>,
    /// Payload byte range of each leaf item.
    payloads: Vec<(usize, usize)>,
}

impl<'a> Node<'a> {
    fn parse(buf: &'a [u8], expect: &Expect) -> Result<Self> {
        let level = expect.root.level;
        let leaf = level == 0;
        let width = if leaf { ITEM } else { KEY_PTR };
        let count = le32(buf, 96) as usize;
        // Only a tree's root leaf may be empty.
        if count > (buf.len() - HEADER) / width || (count == 0 && (!leaf || expect.first.is_some()))
        {
            return Err(invalid("invalid tree item count"));
        }
        let table_end = HEADER + count * width;
        let mut node = Self {
            buf,
            leaf,
            count,
            level,
            below: expect.below,
            payloads: Vec::with_capacity(if leaf { count } else { 0 }),
        };
        let mut previous = None;
        let mut data_end = buf.len();
        for i in 0..count {
            let key = node.key(i)?;
            if previous.is_some_and(|last| last >= key)
                || (i == 0 && expect.first.is_some_and(|first| first != key))
                || expect.below.is_some_and(|below| key >= below)
            {
                return Err(invalid("unordered or misplaced tree keys"));
            }
            previous = Some(key);
            if leaf {
                // Offsets in leaf items are relative to the end of the
                // header. Payloads are packed in decreasing offset order.
                let item = HEADER + i * ITEM;
                let start = HEADER
                    .checked_add(le32(buf, item + 17) as usize)
                    .ok_or_else(|| invalid("leaf offset overflow"))?;
                let len = le32(buf, item + 21) as usize;
                if start < table_end || start > data_end || len > data_end - start {
                    return Err(invalid("overlapping or out-of-range leaf data"));
                }
                data_end = start;
                node.payloads.push((start, start + len));
            }
        }
        Ok(node)
    }

    fn entry(&self, i: usize) -> usize {
        HEADER + i * if self.leaf { ITEM } else { KEY_PTR }
    }

    fn key(&self, i: usize) -> Result<Key> {
        self.buf
            .get(self.entry(i)..)
            .and_then(Key::decode)
            .ok_or_else(|| invalid("tree entry out of range"))
    }

    fn payload(&self, i: usize) -> &'a [u8] {
        self.payloads
            .get(i)
            .and_then(|&(start, end)| self.buf.get(start..end))
            .unwrap_or_default()
    }

    fn child(&self, i: usize) -> Result<Expect> {
        let at = self.entry(i);
        let ptr = self
            .buf
            .get(at..at + KEY_PTR)
            .ok_or_else(|| invalid("tree entry out of range"))?;
        Ok(Expect {
            root: Root {
                addr: le64(ptr, 17),
                level: self.level.saturating_sub(1),
                generation: le64(ptr, 25),
            },
            first: Some(self.key(i)?),
            below: if i + 1 < self.count {
                Some(self.key(i + 1)?)
            } else {
                self.below
            },
        })
    }
}
