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
    /// The fsid tree block headers carry (the metadata UUID).
    fsid: [u8; 16],
    cache: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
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
        if le64(&buf, 80) != root.generation || buf[100] != root.level {
            return Err(invalid("tree block generation or level mismatch"));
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
        let mut expect = Expect {
            root,
            first: None,
            below: None,
        };
        loop {
            let buf = self.block(dev, &expect)?;
            let node = Node::parse(&buf, &expect)?;
            // The last entry at or below `hi`; keys ascend.
            let mut found = None;
            for i in 0..node.count {
                if node.key(i)? > hi {
                    break;
                }
                found = Some(i);
            }
            let Some(i) = found else {
                return Ok(None);
            };
            if node.leaf {
                let key = node.key(i)?;
                return Ok((key >= lo).then(|| (key, node.payload(i).to_vec())));
            }
            expect = node.child(i)?;
        }
    }

    /// Visit every item with a key in `lo..=hi` in ascending order
    /// until `visit` returns `false`.
    pub fn walk(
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
