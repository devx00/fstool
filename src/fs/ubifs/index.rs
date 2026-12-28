//! The index (TNC, "tree node cache" in the kernel) and the journal.
//!
//! The index is a B+tree of index nodes whose leaves point at inode,
//! data, directory-entry and xattr-entry nodes by key. The master node
//! points at its root as of the last commit. Everything written after
//! that commit sits in the journal: the log names the eraseblocks
//! ("buds") that hold new nodes, and replaying them in sequence-number
//! order yields the changes the on-flash index does not have yet. Those
//! are kept here as an overlay that every lookup consults first, so the
//! on-flash index is never rebuilt in memory.

use super::auth::{Auth, Hash, Running};
use super::node::{self, Dent, Key, Loc, Master, Superblock};
use super::{Io, invalid};
use crate::Result;
use crate::block::BlockDevice;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// Index nodes kept decoded; the cache is emptied when it is full.
const ZNODE_CACHE: usize = 4096;
/// Most directory entries accepted under one key. Real collisions are a
/// handful; the limit stops an index that points at itself.
const MAX_COLLISIONS: usize = 1 << 16;

/// The opened volume: how to reach its eraseblocks and what its
/// superblock says.
pub(super) struct Vol {
    pub io: Io,
    pub sb: Superblock,
    pub auth: Option<Auth>,
    pub main_first: u32,
    /// Longest node an index branch may point at.
    pub max_node: u32,
}

impl Vol {
    /// Length of the hash stored with every index branch.
    pub(super) fn hash_len(&self) -> usize {
        self.auth.as_ref().map_or(0, |a| a.algo.len())
    }

    /// Read part of an eraseblock. Eraseblocks past the end of a bare
    /// image were never written and read as erased flash.
    pub(super) fn read_leb(
        &self,
        dev: &mut dyn BlockDevice,
        lnum: u32,
        offs: u32,
        buf: &mut [u8],
    ) -> Result<()> {
        let leb = u64::from(self.sb.leb_size);
        if lnum >= self.sb.leb_cnt || u64::from(offs) + buf.len() as u64 > leb {
            return Err(invalid(format!(
                "LEB {lnum}:{offs} is outside the file system"
            )));
        }
        self.io
            .read(dev, u64::from(lnum) * leb + u64::from(offs), buf)
    }

    /// The part of an eraseblock from `offs` to its end, without the
    /// part that lies past the end of the device.
    pub(super) fn leb_tail(
        &self,
        dev: &mut dyn BlockDevice,
        lnum: u32,
        offs: u32,
    ) -> Result<Vec<u8>> {
        let leb = u64::from(self.sb.leb_size);
        if lnum >= self.sb.leb_cnt || offs > self.sb.leb_size {
            return Err(invalid(format!(
                "LEB {lnum}:{offs} is outside the file system"
            )));
        }
        let start = u64::from(lnum) * leb + u64::from(offs);
        let have = self
            .io
            .size
            .saturating_sub(start)
            .min(leb - u64::from(offs));
        let mut buf = vec![0u8; have as usize];
        self.io.read(dev, start, &mut buf)?;
        Ok(buf)
    }

    /// Whether `loc` can be a node of the main area.
    fn loc_ok(&self, loc: Loc) -> bool {
        loc.lnum >= self.main_first
            && loc.lnum < self.sb.leb_cnt
            && loc.offs.is_multiple_of(node::ALIGN as u32)
            && loc.len as usize >= node::CH_SZ
            && loc.len <= self.max_node
            && u64::from(loc.offs) + u64::from(loc.len) <= u64::from(self.sb.leb_size)
    }

    /// Read and check the node at `loc`, which must be of type `ty`.
    pub(super) fn read_node(&self, dev: &mut dyn BlockDevice, loc: Loc, ty: u8) -> Result<Vec<u8>> {
        if !self.loc_ok(loc) {
            return Err(invalid(format!(
                "node position {}:{} (+{}) is invalid",
                loc.lnum, loc.offs, loc.len
            )));
        }
        let mut buf = vec![0u8; loc.len as usize];
        self.read_leb(dev, loc.lnum, loc.offs, &mut buf)?;
        match node::check_node(&buf) {
            Some(ch) if ch.len == loc.len && ch.node_type == ty => Ok(buf),
            Some(ch) => Err(invalid(format!(
                "node at {}:{} has type {} and length {}, expected type {ty} and length {}",
                loc.lnum, loc.offs, ch.node_type, ch.len, loc.len
            ))),
            None => Err(invalid(format!(
                "node at {}:{} is damaged (bad magic, length or CRC)",
                loc.lnum, loc.offs
            ))),
        }
    }

    /// [`Self::read_node`] for a node reached through the index: also
    /// checks the hash its branch stores when authentication is checked.
    pub(super) fn read_leaf(
        &self,
        dev: &mut dyn BlockDevice,
        leaf: &Leaf,
        ty: u8,
    ) -> Result<Vec<u8>> {
        let buf = self.read_node(dev, leaf.loc, ty)?;
        if node::key_at(&buf, node::CH_SZ) != leaf.key {
            return Err(invalid(format!(
                "node at {}:{} does not carry the key its index entry has",
                leaf.loc.lnum, leaf.loc.offs
            )));
        }
        if let (Some(auth), Some(hash)) = (&self.auth, &leaf.hash) {
            auth.check_hash(&buf, hash.as_bytes(), "a leaf node")?;
        }
        Ok(buf)
    }
}

/// A leaf of the index: a key and where its node is.
#[derive(Clone, Copy)]
pub(super) struct Leaf {
    pub key: Key,
    pub loc: Loc,
    /// Hash of the node, from an authenticated index that is checked.
    pub hash: Option<Hash>,
}

struct Znode {
    level: u16,
    keys: Vec<Key>,
    locs: Vec<Loc>,
    /// Child hashes; empty unless authentication is being checked.
    hashes: Vec<Hash>,
}

impl Znode {
    fn leaf(&self, i: usize) -> Option<Leaf> {
        Some(Leaf {
            key: *self.keys.get(i)?,
            loc: *self.locs.get(i)?,
            hash: self.hashes.get(i).copied(),
        })
    }
}

/// The on-flash index as of the last commit.
pub(super) struct Index {
    root: Loc,
    root_hash: Option<Hash>,
    cache: Mutex<HashMap<(u32, u32), Arc<Znode>>>,
}

impl Index {
    pub(super) fn new(vol: &Vol, mst: &Master) -> Self {
        let verifying = vol.auth.as_ref().is_some_and(Auth::verifying);
        Self {
            root: mst.root,
            root_hash: verifying
                .then(|| Hash::new(mst.hash_root_idx.get(..vol.hash_len()).unwrap_or(&[]))),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Load the index node at `loc`. `level` is the level its parent
    /// implies (`None` for the root); `span` the keys it may hold.
    fn znode(
        &self,
        vol: &Vol,
        dev: &mut dyn BlockDevice,
        loc: Loc,
        level: Option<u16>,
        span: (Key, Key),
        hash: Option<&Hash>,
    ) -> Result<Arc<Znode>> {
        let poisoned = |_| invalid("index cache lock poisoned");
        let cached = self
            .cache
            .lock()
            .map_err(poisoned)?
            .get(&(loc.lnum, loc.offs))
            .cloned();
        let z = match cached {
            Some(z) => z,
            None => {
                let buf = vol.read_node(dev, loc, node::NODE_IDX)?;
                if let (Some(auth), Some(hash)) = (&vol.auth, hash) {
                    auth.check_hash(&buf, hash.as_bytes(), "an index node")?;
                }
                let z = Arc::new(parse_znode(vol, &buf)?);
                let mut cache = self.cache.lock().map_err(poisoned)?;
                if cache.len() >= ZNODE_CACHE {
                    cache.clear();
                }
                cache.insert((loc.lnum, loc.offs), Arc::clone(&z));
                z
            }
        };
        // Checked on every use: a cached node may be reached again
        // through a different (forged) parent.
        let level_ok = match level {
            Some(l) => z.level == l,
            None => z.level <= node::MAX_LEVELS,
        };
        let in_span = z.keys.first().is_some_and(|&k| k >= span.0)
            && z.keys.last().is_some_and(|&k| k <= span.1);
        if !level_ok || !in_span {
            return Err(invalid(format!(
                "index node at {}:{} does not fit its parent",
                loc.lnum, loc.offs
            )));
        }
        Ok(z)
    }

    fn root(&self, vol: &Vol, dev: &mut dyn BlockDevice) -> Result<Arc<Znode>> {
        self.znode(
            vol,
            dev,
            self.root,
            None,
            (0, Key::MAX),
            self.root_hash.as_ref(),
        )
    }

    /// Keys child `i` of `z` may hold, given the span of `z` itself.
    fn child_span(z: &Znode, i: usize, span: (Key, Key)) -> (Key, Key) {
        (
            z.keys.get(i).copied().unwrap_or(span.0),
            z.keys.get(i + 1).copied().unwrap_or(span.1),
        )
    }

    /// The leaf with exactly `key` (the first one, were there several).
    pub(super) fn get(
        &self,
        vol: &Vol,
        dev: &mut dyn BlockDevice,
        key: Key,
    ) -> Result<Option<Leaf>> {
        let mut z = self.root(vol, dev)?;
        let mut span = (0, Key::MAX);
        loop {
            let Some(i) = z.keys.partition_point(|&k| k <= key).checked_sub(1) else {
                return Ok(None);
            };
            let Some(leaf) = z.leaf(i) else {
                return Ok(None);
            };
            if z.level == 0 {
                return Ok((leaf.key == key).then_some(leaf));
            }
            span = Self::child_span(&z, i, span);
            z = self.znode(
                vol,
                dev,
                leaf.loc,
                Some(z.level - 1),
                span,
                leaf.hash.as_ref(),
            )?;
        }
    }

    /// Every leaf whose key lies in `lo..=hi`, in key order.
    pub(super) fn range(
        &self,
        vol: &Vol,
        dev: &mut dyn BlockDevice,
        lo: Key,
        hi: Key,
    ) -> Result<Vec<Leaf>> {
        let mut out: Vec<Leaf> = Vec::new();
        let mut run = 0usize;
        // Depth-first with an explicit stack: (node, its span, next child).
        let mut stack = vec![(self.root(vol, dev)?, (0, Key::MAX), 0usize)];
        while let Some((z, span, next)) = stack.pop() {
            let Some(leaf) = z.leaf(next) else { continue };
            if leaf.key > hi {
                continue;
            }
            stack.push((Arc::clone(&z), span, next + 1));
            if z.level == 0 {
                if leaf.key < lo {
                    continue;
                }
                run = if out.last().is_some_and(|l| l.key == leaf.key) {
                    run + 1
                } else {
                    0
                };
                if run > MAX_COLLISIONS {
                    return Err(invalid("too many index entries share one key"));
                }
                out.push(leaf);
                continue;
            }
            // Equal keys may spill into the next child, so a child is
            // skipped only when its successor starts below `lo`.
            if z.keys.get(next + 1).is_some_and(|&k| k < lo) {
                continue;
            }
            let child_span = Self::child_span(&z, next, span);
            let child = self.znode(
                vol,
                dev,
                leaf.loc,
                Some(z.level - 1),
                child_span,
                leaf.hash.as_ref(),
            )?;
            stack.push((child, child_span, 0));
        }
        Ok(out)
    }
}

fn parse_znode(vol: &Vol, buf: &[u8]) -> Result<Znode> {
    let count = usize::from(node::le16(buf, 24));
    let level = node::le16(buf, 26);
    let hash_len = vol.hash_len();
    let branch = node::BRANCH_SZ + hash_len;
    let verifying = vol.auth.as_ref().is_some_and(Auth::verifying);
    if count == 0 || count as u64 > u64::from(vol.sb.fanout) || level > node::MAX_LEVELS {
        return Err(invalid("index node with a bad child count or level"));
    }
    let body = buf
        .get(node::IDX_NODE_SZ..node::IDX_NODE_SZ + count * branch)
        .ok_or_else(|| invalid("index node is shorter than its branches"))?;
    let mut z = Znode {
        level,
        keys: Vec::with_capacity(count),
        locs: Vec::with_capacity(count),
        hashes: Vec::new(),
    };
    for b in body.chunks_exact(branch) {
        let loc = Loc {
            lnum: node::le32(b, 0),
            offs: node::le32(b, 4),
            len: node::le32(b, 8),
        };
        let key = node::key_at(b, 12);
        if !vol.loc_ok(loc) || node::key_type(key) > node::KEY_XENT {
            return Err(invalid("index branch points outside the main area"));
        }
        if z.keys.last().is_some_and(|&last| last > key) {
            return Err(invalid("index node keys are out of order"));
        }
        z.keys.push(key);
        z.locs.push(loc);
        if verifying {
            z.hashes.push(Hash::new(&b[node::BRANCH_SZ..]));
        }
    }
    Ok(z)
}

/// A stored name and where its entry node is, or `None` once removed.
type NameChange = (Vec<u8>, Option<Loc>);

/// What the journal changes relative to the on-flash index.
#[derive(Default)]
pub(super) struct Overlay {
    /// Inode and data nodes written since the commit.
    plain: BTreeMap<Key, Loc>,
    /// Directory and xattr entries by key: the stored name with `Some`
    /// for an entry written since the commit, `None` for one removed.
    named: BTreeMap<Key, Vec<NameChange>>,
    /// Key ranges removed from the on-flash index, sorted and disjoint
    /// once [`Self::finish`] ran.
    removed: Vec<(Key, Key)>,
    /// Per inode, the file size the journal's data and truncation nodes
    /// imply.
    sizes: HashMap<u32, u64>,
    /// Journal nodes applied.
    pub nodes: u64,
    /// Journal eraseblocks replayed.
    pub buds: u32,
}

impl Overlay {
    pub(super) fn is_empty(&self) -> bool {
        self.nodes == 0 && self.removed.is_empty()
    }

    /// Size of inode `inum` as the journal's data nodes imply it.
    pub(super) fn data_size(&self, inum: u32) -> Option<u64> {
        self.sizes.get(&inum).copied()
    }

    pub(super) fn remove_range(&mut self, lo: Key, hi: Key) {
        if lo > hi {
            return;
        }
        let doomed: Vec<Key> = self.plain.range(lo..=hi).map(|(&k, _)| k).collect();
        for k in doomed {
            self.plain.remove(&k);
        }
        let doomed: Vec<Key> = self.named.range(lo..=hi).map(|(&k, _)| k).collect();
        for k in doomed {
            self.named.remove(&k);
        }
        self.removed.push((lo, hi));
    }

    fn set_name(&mut self, key: Key, name: Vec<u8>, loc: Option<Loc>) {
        let list = self.named.entry(key).or_default();
        match list.iter_mut().find(|(n, _)| *n == name) {
            Some(entry) => entry.1 = loc,
            None => list.push((name, loc)),
        }
    }

    /// Sort and merge the removed ranges for binary search.
    pub(super) fn finish(&mut self) {
        self.removed.sort_unstable();
        let mut merged: Vec<(Key, Key)> = Vec::with_capacity(self.removed.len());
        for &(lo, hi) in &self.removed {
            match merged.last_mut() {
                Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
                _ => merged.push((lo, hi)),
            }
        }
        self.removed = merged;
    }

    fn is_removed(&self, key: Key) -> bool {
        let i = self.removed.partition_point(|&(lo, _)| lo <= key);
        i.checked_sub(1)
            .and_then(|i| self.removed.get(i))
            .is_some_and(|&(_, hi)| key <= hi)
    }
}

/// One journal node, reduced to what replay needs.
enum Change {
    Inode {
        inum: u32,
        deleted: bool,
        loc: Loc,
    },
    Data {
        key: Key,
        end: u64,
        loc: Loc,
    },
    Name {
        key: Key,
        name: Vec<u8>,
        loc: Option<Loc>,
    },
    Truncate {
        inum: u32,
        old_size: u64,
        new_size: u64,
    },
}

struct Bud {
    lnum: u32,
    offs: u32,
    /// Journal hash at this bud's reference node.
    running: Option<Running>,
}

/// Read the log from the master node's log head and collect the buds it
/// references (`ubifs_replay_journal`).
fn read_log(vol: &Vol, dev: &mut dyn BlockDevice, mst: &Master) -> Result<Vec<Bud>> {
    let log_end = node::LOG_LNUM.saturating_add(vol.sb.log_lebs);
    if !(node::LOG_LNUM..log_end).contains(&mst.log_lnum) {
        return Err(invalid("master node's log head is outside the log"));
    }
    let mut running = vol
        .auth
        .as_ref()
        .filter(|a| a.verifying())
        .map(|a| Running::new(a.algo));
    let mut buds: Vec<Bud> = Vec::new();
    let mut seen = HashSet::new();
    let mut cs_sqnum = None;
    let mut lnum = mst.log_lnum;
    for _ in 0..vol.sb.log_lebs {
        let buf = vol.leb_tail(dev, lnum, 0)?;
        let nodes = node::scan(&buf);
        let Some(first) = nodes.first() else { break };
        match cs_sqnum {
            None => {
                if first.ch.node_type != node::NODE_CS
                    || node::le64(&buf, first.at + 24) != mst.cmt_no
                {
                    return Err(invalid(
                        "the log does not start with the commit the master node names",
                    ));
                }
                cs_sqnum = Some(first.ch.sqnum);
                if let (Some(r), Some(cs)) =
                    (&mut running, buf.get(first.at..first.at + node::CS_NODE_SZ))
                {
                    r.update(cs);
                }
            }
            // An eraseblock of an older log: the current one ends here.
            Some(cs) if first.ch.sqnum < cs => break,
            Some(_) => {}
        }
        for (i, n) in nodes.iter().enumerate() {
            match n.ch.node_type {
                node::NODE_REF if n.ch.len as usize >= node::REF_NODE_SZ => {
                    let raw = &buf[n.at..n.at + node::REF_NODE_SZ];
                    let (bud_lnum, offs) = (node::le32(raw, 24), node::le32(raw, 28));
                    if bud_lnum < vol.main_first
                        || bud_lnum >= vol.sb.leb_cnt
                        || offs > vol.sb.leb_size
                        || !offs.is_multiple_of(node::ALIGN as u32)
                    {
                        return Err(invalid("log references a bud outside the main area"));
                    }
                    if let Some(r) = &mut running {
                        r.update(raw);
                    }
                    if seen.insert(bud_lnum) {
                        buds.push(Bud {
                            lnum: bud_lnum,
                            offs,
                            running: running.clone(),
                        });
                    }
                }
                node::NODE_CS if i == 0 => {}
                node::NODE_AUTH => {}
                _ => return Err(invalid("unexpected node in the log")),
            }
        }
        lnum = if lnum + 1 >= log_end {
            node::LOG_LNUM
        } else {
            lnum + 1
        };
    }
    Ok(buds)
}

/// How many of a bud's nodes are covered by an authentication node
/// (`authenticate_sleb`). Without a key every node counts.
fn authenticated(
    vol: &Vol,
    buf: &[u8],
    nodes: &[node::Scanned],
    bud: &Bud,
    is_last: bool,
) -> Result<usize> {
    let (Some(auth), Some(mut running)) = (&vol.auth, bud.running.clone()) else {
        return Ok(nodes.len());
    };
    let Some(key) = &auth.key else {
        return Ok(nodes.len());
    };
    let mut covered = 0;
    for (i, n) in nodes.iter().enumerate() {
        let raw = buf.get(n.at..n.at + n.ch.len as usize).unwrap_or(&[]);
        if n.ch.node_type == node::NODE_AUTH {
            if !auth.journal_hmac_ok(key, &running, raw.get(node::CH_SZ..).unwrap_or(&[])) {
                return Err(invalid(format!(
                    "authentication: HMAC mismatch in the journal (LEB {})",
                    bud.lnum
                )));
            }
            covered = i + 1;
        } else {
            running.update(raw);
        }
    }
    // Power loss may leave nodes without their authentication node, but
    // only in the bud that was being written.
    if covered < nodes.len() && !is_last {
        return Err(invalid(format!(
            "authentication: unauthenticated journal nodes in LEB {}",
            bud.lnum
        )));
    }
    Ok(covered)
}

fn change_of(raw: &[u8], ch: node::Ch, loc: Loc) -> Result<Option<(u64, Change)>> {
    let key = node::key_at(raw, node::CH_SZ);
    let inum = node::key_inum(key);
    let bad = || invalid(format!("damaged journal node at {}:{}", loc.lnum, loc.offs));
    let change = match ch.node_type {
        node::NODE_INO
            if raw.len() >= node::INO_NODE_SZ && node::key_type(key) == node::KEY_INO =>
        {
            Change::Inode {
                inum,
                deleted: node::le32(raw, 92) == 0,
                loc,
            }
        }
        node::NODE_DATA
            if raw.len() >= node::DATA_NODE_SZ && node::key_type(key) == node::KEY_DATA =>
        {
            Change::Data {
                key,
                end: u64::from(node::key_value(key)) * node::BLOCK_SIZE as u64
                    + u64::from(node::le32(raw, 40)),
                loc,
            }
        }
        node::NODE_DENT | node::NODE_XENT => {
            let want = if ch.node_type == node::NODE_DENT {
                node::KEY_DENT
            } else {
                node::KEY_XENT
            };
            if raw.len() < node::DENT_NODE_SZ || node::key_type(key) != want {
                return Err(bad());
            }
            let dent = Dent::parse(raw)?;
            Change::Name {
                key,
                loc: (dent.inum != 0).then_some(loc),
                name: dent.name,
            }
        }
        node::NODE_TRUN if raw.len() >= node::TRUN_NODE_SZ => Change::Truncate {
            inum: node::le32(raw, 24),
            old_size: node::le64(raw, 40),
            new_size: node::le64(raw, 48),
        },
        node::NODE_AUTH => return Ok(None),
        _ => return Err(bad()),
    };
    Ok(Some((ch.sqnum, change)))
}

/// Replay the journal into an [`Overlay`]. `recovering` is set when the
/// file system was not unmounted cleanly: only then may data nodes lie
/// past the size their inode records.
pub(super) fn replay(
    vol: &Vol,
    dev: &mut dyn BlockDevice,
    mst: &Master,
    recovering: bool,
) -> Result<Overlay> {
    let buds = read_log(vol, dev, mst)?;
    let mut changes: Vec<(u64, Change)> = Vec::new();
    for (i, bud) in buds.iter().enumerate() {
        let buf = vol.leb_tail(dev, bud.lnum, bud.offs)?;
        let nodes = node::scan(&buf);
        let count = authenticated(vol, &buf, &nodes, bud, i + 1 == buds.len())?;
        for n in nodes.iter().take(count) {
            let raw = buf.get(n.at..n.at + n.ch.len as usize).unwrap_or(&[]);
            let loc = Loc {
                lnum: bud.lnum,
                // `at` is below the LEB size, which fits `u32`.
                offs: bud.offs + n.at as u32,
                len: n.ch.len,
            };
            if let Some(change) = change_of(raw, n.ch, loc)? {
                changes.push(change);
            }
        }
    }
    changes.sort_by_key(|&(sqnum, _)| sqnum);

    let mut overlay = Overlay {
        buds: buds.len() as u32,
        nodes: changes.len() as u64,
        ..Overlay::default()
    };
    for (_, change) in changes {
        match change {
            Change::Inode { inum, deleted, loc } => {
                let (lo, hi) = node::inode_span(inum);
                if deleted {
                    overlay.remove_range(lo, hi);
                    overlay.sizes.remove(&inum);
                } else {
                    overlay.plain.insert(lo, loc);
                }
            }
            Change::Data { key, end, loc } => {
                overlay.plain.insert(key, loc);
                let size = overlay.sizes.entry(node::key_inum(key)).or_insert(0);
                *size = (*size).max(end);
            }
            Change::Name { key, name, loc } => overlay.set_name(key, name, loc),
            Change::Truncate {
                inum,
                old_size,
                new_size,
            } => {
                // Blocks wholly past the new size go; the block the new
                // size cuts through was rewritten by the truncation.
                let block = node::BLOCK_SIZE as u64;
                let first = new_size.div_ceil(block);
                let last = old_size.div_ceil(block).saturating_sub(1);
                let max = u64::from(node::KEY_VALUE_MASK);
                if first <= last.min(max) {
                    overlay.remove_range(
                        node::key(inum, node::KEY_DATA, first as u32),
                        node::key(inum, node::KEY_DATA, last.min(max) as u32),
                    );
                }
                overlay.sizes.insert(inum, new_size);
            }
        }
    }
    if !recovering {
        overlay.sizes.clear();
    }
    overlay.finish();
    Ok(overlay)
}

/// Inode numbers the orphan area lists for the current commit
/// (`kill_orphans`): inodes that were unlinked while open and are to be
/// deleted on the next mount.
pub(super) fn read_orphans(vol: &Vol, dev: &mut dyn BlockDevice) -> Result<Vec<u64>> {
    const LAST_FLAG: u64 = 1 << 63;
    let Some(first) = vol.sb.orph_first() else {
        return Ok(Vec::new());
    };
    let mut inums = Vec::new();
    let (mut last_cmt_no, mut last_flagged) = (0u64, false);
    'area: for lnum in first..first.saturating_add(vol.sb.orph_lebs) {
        // Eraseblocks past the end of the device were never written.
        if u64::from(lnum) * u64::from(vol.sb.leb_size) >= vol.io.size {
            break;
        }
        let buf = vol.leb_tail(dev, lnum, 0)?;
        for n in node::scan(&buf) {
            if n.ch.node_type != node::NODE_ORPH || (n.ch.len as usize) < node::ORPH_NODE_SZ {
                return Err(invalid("unexpected node in the orphan area"));
            }
            let raw = buf.get(n.at..n.at + n.ch.len as usize).unwrap_or(&[]);
            let word = node::le64(raw, 24);
            let cmt_no = word & !LAST_FLAG;
            // A node older than a finished orphan commit is out of date,
            // and so is everything after it.
            if cmt_no < last_cmt_no && last_flagged {
                break 'area;
            }
            inums.extend(
                raw.get(node::ORPH_NODE_SZ..)
                    .unwrap_or(&[])
                    .chunks_exact(8)
                    .map(|c| node::le64(c, 0)),
            );
            last_cmt_no = cmt_no;
            last_flagged = word & LAST_FLAG != 0;
        }
    }
    Ok(inums)
}

/// The index as a reader sees it: the committed tree with the journal
/// applied.
pub(super) struct Tree {
    pub index: Index,
    pub overlay: Overlay,
}

impl Tree {
    /// The node of an inode or data key.
    pub(super) fn get(
        &self,
        vol: &Vol,
        dev: &mut dyn BlockDevice,
        key: Key,
    ) -> Result<Option<Leaf>> {
        if let Some(&loc) = self.overlay.plain.get(&key) {
            return Ok(Some(Leaf {
                key,
                loc,
                hash: None,
            }));
        }
        if self.overlay.is_removed(key) {
            return Ok(None);
        }
        self.index.get(vol, dev, key)
    }

    /// The directory or xattr entries with keys in `lo..=hi`, in key
    /// order. `ty` is the node type the keys belong to.
    pub(super) fn entries(
        &self,
        vol: &Vol,
        dev: &mut dyn BlockDevice,
        lo: Key,
        hi: Key,
        ty: u8,
    ) -> Result<Vec<Dent>> {
        let journal = !self.overlay.is_empty();
        let mut out = Vec::new();
        for leaf in self.index.range(vol, dev, lo, hi)? {
            if self.overlay.is_removed(leaf.key) {
                continue;
            }
            let dent = match vol
                .read_leaf(dev, &leaf, ty)
                .and_then(|raw| Dent::parse(&raw))
            {
                Ok(dent) => dent,
                // With a journal to replay the committed index may point
                // at an entry that was deleted and garbage-collected; the
                // kernel treats such a branch as not matching.
                Err(_) if journal => continue,
                Err(e) => return Err(e),
            };
            let shadowed = self
                .overlay
                .named
                .get(&leaf.key)
                .is_some_and(|list| list.iter().any(|(name, _)| *name == dent.name));
            if !shadowed {
                out.push(dent);
            }
        }
        if journal {
            for (&key, list) in self.overlay.named.range(lo..=hi) {
                for (_, loc) in list {
                    let Some(loc) = *loc else { continue };
                    let leaf = Leaf {
                        key,
                        loc,
                        hash: None,
                    };
                    out.push(Dent::parse(&vol.read_leaf(dev, &leaf, ty)?)?);
                }
            }
            out.sort_by_key(|d| d.key);
        }
        Ok(out)
    }
}
