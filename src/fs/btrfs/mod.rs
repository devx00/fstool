//! Read-only Btrfs.
//!
//! Reads single- and multi-device volumes in every block-group profile
//! (SINGLE, DUP, RAID0, RAID1, RAID1C3, RAID1C4, RAID10, RAID5, RAID6),
//! falling back to another mirror or to parity reconstruction when a
//! member is absent. Subvolumes and snapshots appear as directories
//! where they are linked, the default subvolume is honoured, and any
//! subvolume can be opened by id or path. Inline and regular extents may
//! be compressed with zlib, LZO or zstd.
//!
//! Superblock, tree block and data checksums are verified on access.
//! Valid pending tree logs are replayed as read-only overlays.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, StatFs, XattrPair};
use crate::{Error, Result};
use std::collections::BTreeSet;

mod csum;
mod file;
mod tree;
mod volume;
pub use csum::Checksum;
pub use file::FileReader;
use tree::{Key, Root, Trees};
readonly_filesystem!(Btrfs, "btrfs", xattrs);

const SUPER: u64 = 65536;
const MAGIC: &[u8; 8] = b"_BHRfS_M";
const INODE_ITEM: u8 = 1;
const INODE_REF: u8 = 12;
const XATTR_ITEM: u8 = 24;
const DIR_ITEM: u8 = 84;
const DIR_INDEX: u8 = 96;
const EXTENT_DATA: u8 = 108;
const ROOT_ITEM: u8 = 132;
const ROOT_BACKREF: u8 = 144;
const ROOT_REF: u8 = 156;
/// Inode number of the empty directory standing in for a subvolume
/// that a snapshot's tree names but does not contain.
const EMPTY_SUBVOLUME_DIR: u64 = 2;
/// Tree id of the top-level subvolume.
pub const TOP_LEVEL: u64 = 5;
/// Object id of the root tree directory that names the default subvolume.
const ROOT_TREE_DIR: u64 = 6;
const FIRST_FREE: u64 = 256;
const LAST_FREE: u64 = u64::MAX - 256;
/// Longest chain of path components followed when naming a subvolume.
const MAX_DEPTH: usize = 4096;
const LOG_OBJECTID: u64 = u64::MAX - 5;
const METADATA_UUID: u64 = 1 << 10;
/// Mixed backrefs, default subvolume, mixed groups, LZO and zstd
/// compression, big metadata, extended refs, RAID5/6, skinny metadata,
/// no-holes, metadata UUID, RAID1C3/4 and simple quotas.
const SUPPORTED: u64 = 0x1_0fff;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("btrfs: {reason}"))
}
fn unsupported(reason: &str) -> Error {
    Error::Unsupported(format!("btrfs: {reason}"))
}
// Callers check lengths first; a short slice reads as zero.
fn le16(buf: &[u8], off: usize) -> u16 {
    buf.get(off..)
        .and_then(|b| b.first_chunk())
        .map_or(0, |b| u16::from_le_bytes(*b))
}
fn le32(buf: &[u8], off: usize) -> u32 {
    buf.get(off..)
        .and_then(|b| b.first_chunk())
        .map_or(0, |b| u32::from_le_bytes(*b))
}
fn le64(buf: &[u8], off: usize) -> u64 {
    buf.get(off..)
        .and_then(|b| b.first_chunk())
        .map_or(0, |b| u64::from_le_bytes(*b))
}

/// The directory-item hash of a name: CRC-32C seeded with `!1`, without
/// the final inversion.
fn name_hash(name: &[u8]) -> u64 {
    u64::from(!crate::crc::crc32c_append(1, name))
}

/// Read and validate a primary superblock.
fn superblock(dev: &mut dyn BlockDevice) -> Result<([u8; 4096], Checksum)> {
    let mut sb = [0; 4096];
    if dev.total_size() < SUPER + 4096 {
        return Err(invalid("truncated superblock"));
    }
    dev.read_at(SUPER, &mut sb)?;
    if &sb[64..72] != MAGIC || le64(&sb, 48) != SUPER {
        return Err(invalid("bad primary superblock"));
    }
    let csum = Checksum::from_type(le16(&sb, 196))?;
    if !csum.verify(&sb) {
        return Err(invalid("superblock checksum mismatch"));
    }
    Ok((sb, csum))
}

/// Whether `dev` carries a Btrfs primary superblock signature.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let mut head = [0; 72];
    if dev.total_size() < SUPER + 4096 {
        return Ok(false);
    }
    dev.read_at(SUPER, &mut head)?;
    Ok(&head[64..72] == MAGIC && le64(&head, 48) == SUPER)
}

/// Which subvolume a volume presents as its root directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SubvolumeSelector {
    /// The volume's default subvolume, as `mount` without options.
    #[default]
    Default,
    /// The top-level subvolume (id 5), whatever the default is.
    TopLevel,
    /// The subvolume or snapshot with this tree id.
    Id(u64),
    /// The subvolume or snapshot at this path below the top level.
    Path(String),
}

/// Inputs to [`Btrfs::open_with`] that the primary device cannot supply.
#[derive(Default)]
pub struct Options {
    /// The other member devices of a multi-device volume, in any
    /// order. Each is matched by the filesystem and device ids in its
    /// own superblock. Members may be left out as far as the volume's
    /// redundancy allows.
    pub devices: Vec<Box<dyn BlockDevice>>,
    /// The subvolume to present as the root directory.
    pub subvolume: SubvolumeSelector,
}

/// A subvolume or snapshot, as listed by [`Btrfs::subvolumes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subvolume {
    /// Tree id; [`TOP_LEVEL`] for the top-level subvolume.
    pub id: u64,
    /// Tree id of the subvolume that contains this one, 0 for the top level.
    pub parent_id: u64,
    /// Path below the top-level subvolume, empty for the top level.
    pub path: String,
    /// Generation of the subvolume's last change.
    pub generation: u64,
    /// The subvolume's UUID, zero if the volume predates subvolume UUIDs.
    pub uuid: [u8; 16],
    /// UUID of the subvolume this snapshot was taken from.
    pub parent_uuid: Option<[u8; 16]>,
    /// Whether the subvolume is marked read-only.
    pub read_only: bool,
    /// Whether this is the volume's default subvolume.
    pub is_default: bool,
}

impl Subvolume {
    /// Whether this subvolume was created as a snapshot of another.
    pub fn is_snapshot(&self) -> bool {
        self.parent_uuid.is_some()
    }
}

/// The tree of one subvolume.
#[derive(Clone, Copy)]
struct Tree {
    id: u64,
    root: Root,
    /// Object id of the subvolume's root directory.
    dir: u64,
}

struct Inode {
    tree: Tree,
    id: u64,
    attrs: FileAttrs,
    nodatasum: bool,
}

/// Where a directory entry leads.
enum Target {
    Inode(u64),
    Subvolume(u64),
}

/// An open Btrfs volume. The logical chunk map and a bounded cache of
/// tree blocks are kept resident. Everything else is fetched by B-tree
/// key as needed.
pub struct Btrfs {
    trees: Trees,
    roots: Root,
    csum_root: Root,
    top: Tree,
    default: u64,
    total: u64,
    used: u64,
    devices: u64,
    checksum: Checksum,
    uuid: [u8; 16],
    label: String,
}

impl Btrfs {
    /// Open a volume through its default subvolume. A multi-device
    /// volume opens as far as this one device can serve it.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open a volume with further member devices or a chosen subvolume.
    ///
    /// `dev` is any one member. It must be passed to every later call.
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let (sb, checksum) = superblock(dev)?;
        let incompat = le64(&sb, 188);
        if incompat & !SUPPORTED != 0 {
            return Err(unsupported(
                "zoned, extent-tree-v2, raid-stripe-tree or unknown incompatible features",
            ));
        }
        let uuid: [u8; 16] = sb[32..48].try_into().map_err(|_| invalid("short fsid"))?;
        let mut fsid = uuid;
        if incompat & METADATA_UUID != 0 {
            fsid.copy_from_slice(&sb[571..587]);
        }
        let mut trees = Trees::new(&sb, checksum, fsid, le64(&sb, 201))?;
        for mut member in options.devices {
            let (other, _) = superblock(member.as_mut())?;
            if other[32..48] != uuid {
                return Err(Error::InvalidArgument(
                    "btrfs: member device belongs to another filesystem".into(),
                ));
            }
            trees.volume.add_member(le64(&other, 201), member)?;
        }
        let chunk_root = Root {
            addr: le64(&sb, 88),
            level: sb[199],
            generation: le64(&sb, 164),
        };
        trees.load_chunks(dev, chunk_root)?;
        let root_tree = Root {
            addr: le64(&sb, 80),
            level: sb[198],
            generation: le64(&sb, 72),
        };
        let log_addr = le64(&sb, 96);
        if log_addr != 0 {
            let log_tree = Root {
                addr: log_addr,
                generation: u64::MAX,
                level: sb[200],
            };
            let mut log_roots = Vec::new();
            trees.walk(
                dev,
                log_tree,
                Key(LOG_OBJECTID, ROOT_ITEM, 0),
                Key(LOG_OBJECTID, ROOT_ITEM, u64::MAX),
                &mut |key, item| {
                    if key.2 != TOP_LEVEL && key.2 < FIRST_FREE {
                        return Err(invalid("invalid subvolume id in tree log"));
                    }
                    if item.len() < 239 {
                        return Err(invalid("short tree-log root item"));
                    }
                    log_roots.push((
                        key.2,
                        Root {
                            addr: le64(item, 176),
                            generation: u64::MAX,
                            level: item[238],
                        },
                    ));
                    Ok(true)
                },
            )?;
            if log_roots.is_empty() {
                return Err(invalid("tree log has no subvolume roots"));
            }
            for (id, log) in log_roots {
                let (_, committed) = trees
                    .last(
                        dev,
                        root_tree,
                        Key(id, ROOT_ITEM, 0),
                        Key(id, ROOT_ITEM, u64::MAX),
                    )?
                    .ok_or_else(|| {
                        invalid(&format!("tree log names missing subvolume root {id}"))
                    })?;
                if committed.len() < 239 {
                    return Err(invalid("short committed root item for tree log"));
                }
                trees.install_log(dev, le64(&committed, 176), log)?;
            }
        }
        let csum_item = trees
            .last(
                dev,
                root_tree,
                Key(7, ROOT_ITEM, 0),
                Key(7, ROOT_ITEM, u64::MAX),
            )?
            .map(|(_, item)| item)
            .ok_or_else(|| invalid("missing checksum tree root"))?;
        if csum_item.len() < 239 {
            return Err(invalid("short checksum tree root"));
        }
        let csum_root = Root {
            addr: le64(&csum_item, 176),
            generation: le64(&csum_item, 160),
            level: csum_item[238],
        };
        let label = sb[299..555].split(|&b| b == 0).next().unwrap_or_default();
        let mut fs = Self {
            trees,
            roots: root_tree,
            csum_root,
            top: Tree {
                id: 0,
                root: chunk_root,
                dir: 0,
            },
            default: TOP_LEVEL,
            total: le64(&sb, 112),
            used: le64(&sb, 120),
            devices: le64(&sb, 136),
            checksum,
            uuid,
            label: String::from_utf8_lossy(label).into_owned(),
        };
        fs.default = fs.find_default(dev)?;
        fs.set_subvolume(dev, &options.subvolume)?;
        Ok(fs)
    }

    /// Filesystem label, empty if unset.
    pub fn volume_name(&self) -> &str {
        &self.label
    }
    /// The filesystem UUID.
    pub fn uuid(&self) -> [u8; 16] {
        self.uuid
    }
    /// Btrfs sector size, in bytes.
    pub fn sector_size(&self) -> u32 {
        self.trees.sector
    }
    /// B-tree node size, in bytes.
    pub fn node_size(&self) -> u32 {
        self.trees.node
    }
    /// The metadata checksum algorithm.
    pub fn checksum(&self) -> Checksum {
        self.checksum
    }
    /// Number of member devices the superblock declares.
    pub fn num_devices(&self) -> u64 {
        self.devices
    }
    /// Device ids the chunk map refers to that were not supplied.
    pub fn missing_devices(&self) -> Vec<u64> {
        let mut ids = self.trees.volume.device_ids();
        ids.retain(|&id| !self.trees.volume.present(id));
        ids
    }
    /// Tree id of the subvolume presented as the root directory.
    pub fn subvolume_id(&self) -> u64 {
        self.top.id
    }
    /// Tree id of the volume's default subvolume.
    pub fn default_subvolume_id(&self) -> u64 {
        self.default
    }

    /// Present another subvolume or snapshot as the root directory.
    pub fn set_subvolume(
        &mut self,
        dev: &mut dyn BlockDevice,
        subvolume: &SubvolumeSelector,
    ) -> Result<()> {
        let id = match subvolume {
            SubvolumeSelector::Default => self.default,
            SubvolumeSelector::TopLevel => TOP_LEVEL,
            SubvolumeSelector::Id(id) => *id,
            SubvolumeSelector::Path(path) => {
                let top = self.tree(dev, TOP_LEVEL)?;
                let inode = self.lookup_from(dev, top, path)?;
                if inode.id != inode.tree.dir {
                    return Err(Error::InvalidArgument(format!(
                        "btrfs: {path:?} is not a subvolume"
                    )));
                }
                inode.tree.id
            }
        };
        let tree = self.tree(dev, id)?;
        if self.inode(dev, tree, tree.dir)?.attrs.kind != EntryKind::Dir {
            return Err(invalid("invalid root directory"));
        }
        self.top = tree;
        Ok(())
    }

    /// Every subvolume and snapshot linked into the volume, the top
    /// level first, then by ascending id.
    pub fn subvolumes(&self, dev: &mut dyn BlockDevice) -> Result<Vec<Subvolume>> {
        let mut ids = vec![TOP_LEVEL];
        let lo = Key(FIRST_FREE, ROOT_ITEM, 0);
        let hi = Key(LAST_FREE, ROOT_ITEM, u64::MAX);
        self.trees.walk(dev, self.roots, lo, hi, &mut |key, _| {
            if key.1 == ROOT_ITEM && ids.last() != Some(&key.0) {
                ids.push(key.0);
            }
            Ok(true)
        })?;
        let mut subvolumes = Vec::new();
        for id in ids {
            // A subvolume without a path is unlinked and awaits cleanup.
            let Some((parent_id, path)) = self.subvolume_path(dev, id)? else {
                continue;
            };
            let item = self.root_item(dev, id)?;
            let field = |off: usize| -> [u8; 16] {
                item.get(off..)
                    .and_then(|b| b.first_chunk())
                    .copied()
                    .unwrap_or_default()
            };
            subvolumes.push(Subvolume {
                id,
                parent_id,
                path,
                generation: le64(&item, 160),
                uuid: field(247),
                parent_uuid: Some(field(263)).filter(|uuid| *uuid != [0; 16]),
                read_only: le64(&item, 208) & 1 != 0,
                is_default: id == self.default,
            });
        }
        Ok(subvolumes)
    }

    /// The parent tree id and top-level-relative path of a subvolume,
    /// `None` if it is not linked anywhere.
    fn subvolume_path(&self, dev: &mut dyn BlockDevice, id: u64) -> Result<Option<(u64, String)>> {
        let mut parts: Vec<String> = Vec::new();
        let mut parent = 0;
        let mut current = id;
        while current != TOP_LEVEL {
            let lo = Key(current, ROOT_BACKREF, 0);
            let hi = Key(current, ROOT_BACKREF, u64::MAX);
            let Some((key, item)) = self.first(dev, self.roots, lo, hi)? else {
                return Ok(None);
            };
            if current == id {
                parent = key.2;
            }
            let (Some(name), Ok(tree)) = (ref_name(&item, 16), self.tree(dev, key.2)) else {
                return Ok(None);
            };
            parts.push(name);
            // Climb from the directory holding the link to the root of
            // the containing subvolume.
            let mut dir = le64(&item, 0);
            while dir != tree.dir {
                let lo = Key(dir, INODE_REF, 0);
                let hi = Key(dir, INODE_REF, u64::MAX);
                let Some((key, item)) = self.first(dev, tree.root, lo, hi)? else {
                    return Ok(None);
                };
                let Some(name) = ref_name(&item, 8) else {
                    return Ok(None);
                };
                parts.push(name);
                if parts.len() > MAX_DEPTH {
                    return Err(invalid("subvolume path too deep"));
                }
                dir = key.2;
            }
            if parts.len() > MAX_DEPTH {
                return Err(invalid("subvolume path too deep"));
            }
            current = key.2;
        }
        parts.reverse();
        Ok(Some((parent, parts.join("/"))))
    }

    fn first(
        &self,
        dev: &mut dyn BlockDevice,
        root: Root,
        lo: Key,
        hi: Key,
    ) -> Result<Option<(Key, Vec<u8>)>> {
        let mut found = None;
        self.trees.walk(dev, root, lo, hi, &mut |key, item| {
            found = Some((key, item.to_vec()));
            Ok(false)
        })?;
        Ok(found)
    }

    /// The default subvolume named by the root tree directory.
    fn find_default(&self, dev: &mut dyn BlockDevice) -> Result<u64> {
        let key = Key(ROOT_TREE_DIR, DIR_ITEM, name_hash(b"default"));
        let mut id = TOP_LEVEL;
        if let Some(item) = self.trees.item(dev, self.roots, key)? {
            entries(&item, |location, name, _| {
                if name == b"default" && location.1 == ROOT_ITEM {
                    id = location.0;
                }
                Ok(())
            })?;
        }
        Ok(id)
    }

    fn root_item(&self, dev: &mut dyn BlockDevice, id: u64) -> Result<Vec<u8>> {
        if id != TOP_LEVEL && !(FIRST_FREE..=LAST_FREE).contains(&id) {
            return Err(Error::InvalidArgument(format!(
                "btrfs: {id} is not a subvolume id"
            )));
        }
        // A snapshot's root item is keyed by the transaction that made it.
        let lo = Key(id, ROOT_ITEM, 0);
        let hi = Key(id, ROOT_ITEM, u64::MAX);
        match self.trees.last(dev, self.roots, lo, hi)? {
            Some((_, item)) if item.len() >= 239 => Ok(item),
            Some(_) => Err(invalid("short subvolume root item")),
            None => Err(Error::InvalidArgument(format!(
                "btrfs: no subvolume with id {id}"
            ))),
        }
    }

    fn tree(&self, dev: &mut dyn BlockDevice, id: u64) -> Result<Tree> {
        let item = self.root_item(dev, id)?;
        Ok(Tree {
            id,
            root: Root {
                addr: le64(&item, 176),
                level: item[238],
                generation: le64(&item, 160),
            },
            dir: le64(&item, 168),
        })
    }

    fn stats(&self) -> StatFs {
        let sector = u64::from(self.sector_size());
        let free = self.total.saturating_sub(self.used) / sector;
        StatFs {
            block_size: self.sector_size(),
            blocks: self.total / sector,
            blocks_free: free,
            blocks_avail: free,
            inodes: 0,
            inodes_free: 0,
            name_max: 255,
        }
    }

    fn inode(&self, dev: &mut dyn BlockDevice, tree: Tree, id: u64) -> Result<Inode> {
        let b = self
            .trees
            .item(dev, tree.root, Key(id, INODE_ITEM, 0))?
            .filter(|b| b.len() >= 160)
            .ok_or_else(|| invalid("missing or short inode item"))?;
        let mode = le32(&b, 52) as u16;
        let kind = match mode & 0o170000 {
            0o100000 => EntryKind::Regular,
            0o040000 => EntryKind::Dir,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => return Err(invalid("invalid inode mode")),
        };
        let time = |off| (le64(&b, off) as i64).clamp(0, i64::from(u32::MAX)) as u32;
        let size = le64(&b, 16);
        if size > i64::MAX as u64 {
            return Err(invalid("inode too large"));
        }
        let rdev = le64(&b, 56);
        let attrs = FileAttrs {
            kind,
            mode: mode & 0o7777,
            uid: le32(&b, 44),
            gid: le32(&b, 48),
            size,
            blocks: le64(&b, 24).div_ceil(512),
            nlink: le32(&b, 40),
            atime: time(112),
            ctime: time(124),
            mtime: time(136),
            rdev: if matches!(kind, EntryKind::Char | EntryKind::Block) {
                device_number(rdev)
            } else {
                0
            },
            inode: inode_number(id),
        };
        Ok(Inode {
            tree,
            id,
            attrs,
            nodatasum: le64(&b, 64) & 1 != 0,
        })
    }

    /// Resolve a directory entry's location key to the inode it names,
    /// crossing into a subvolume where one is linked.
    fn target(&self, dev: &mut dyn BlockDevice, tree: Tree, target: Target) -> Result<Inode> {
        match target {
            Target::Inode(id) => self.inode(dev, tree, id),
            Target::Subvolume(id) => {
                // A snapshot copies the entries of nested subvolumes but
                // not the subvolumes: without a reference from this tree
                // the entry is an empty placeholder directory.
                let key = Key(tree.id, ROOT_REF, id);
                if self.trees.item(dev, self.roots, key)?.is_none() {
                    let mut attrs = self.inode(dev, tree, tree.dir)?.attrs;
                    attrs.inode = EMPTY_SUBVOLUME_DIR as u32;
                    attrs.size = 0;
                    attrs.blocks = 0;
                    return Ok(Inode {
                        tree,
                        id: EMPTY_SUBVOLUME_DIR,
                        attrs,
                        nodatasum: false,
                    });
                }
                let tree = self.tree(dev, id)?;
                self.inode(dev, tree, tree.dir)
            }
        }
    }

    fn children(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        mut visit: impl FnMut(&[u8], Target) -> Result<()>,
    ) -> Result<()> {
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("btrfs: expected directory".into()));
        }
        let lo = Key(dir.id, DIR_INDEX, 0);
        let hi = Key(dir.id, DIR_INDEX, u64::MAX);
        self.trees.walk(dev, dir.tree.root, lo, hi, &mut |_, item| {
            entries(item, |location, name, _| {
                visit(name, child(dir.id, location, name)?)
            })?;
            Ok(true)
        })
    }

    fn lookup_from(&self, dev: &mut dyn BlockDevice, tree: Tree, path: &str) -> Result<Inode> {
        let mut inode = self.inode(dev, tree, tree.dir)?;
        let mut ancestors = BTreeSet::new();
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if part == ".." {
                return Err(Error::InvalidArgument(
                    "btrfs: parent path component".into(),
                ));
            }
            if inode.attrs.kind != EntryKind::Dir {
                return Err(Error::InvalidArgument("btrfs: expected directory".into()));
            }
            ancestors.insert((inode.tree.id, inode.id));
            let mut found = None;
            self.children(dev, &inode, |name, target| {
                if name == part.as_bytes() {
                    found = Some(target);
                }
                Ok(())
            })?;
            let target =
                found.ok_or_else(|| Error::InvalidArgument(format!("btrfs: missing {path:?}")))?;
            inode = self.target(dev, inode.tree, target)?;
            if ancestors.contains(&(inode.tree.id, inode.id)) {
                return Err(invalid("directory cycle"));
            }
        }
        Ok(inode)
    }

    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Inode> {
        self.lookup_from(dev, self.top, path)
    }

    /// List directory entries in directory-index order. A subvolume
    /// or snapshot linked into the directory is listed as a directory.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut found = Vec::new();
        self.children(dev, &dir, |name, target| {
            found.push((String::from_utf8_lossy(name).into_owned(), target));
            Ok(())
        })?;
        let mut list = Vec::with_capacity(found.len());
        for (name, target) in found {
            let child = self.target(dev, dir.tree, target)?;
            list.push(DirEntry {
                name,
                inode: child.attrs.inode,
                kind: child.attrs.kind,
                size: if child.attrs.kind == EntryKind::Regular {
                    child.attrs.size
                } else {
                    0
                },
            });
        }
        Ok(list)
    }

    /// Open a seekable stream over the file's data.
    pub fn open_file_reader<'a>(
        &'a self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let inode = self.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "btrfs: expected regular file".into(),
            ));
        }
        Ok(FileReader::open(self, dev, inode))
    }

    /// Read the stored UTF-8 target of a symbolic link.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let inode = self.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "btrfs: expected symbolic link".into(),
            ));
        }
        if !(1..=65535).contains(&inode.attrs.size) {
            return Err(invalid("invalid symlink length"));
        }
        let mut data = vec![0; inode.attrs.size as usize];
        std::io::Read::read_exact(&mut FileReader::open(self, dev, inode), &mut data)?;
        if data.contains(&0) {
            return Err(invalid("NUL in symbolic link"));
        }
        String::from_utf8(data).map_err(|_| unsupported("non-UTF-8 symbolic link"))
    }

    /// The extended attributes of a file, directory or symbolic link.
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let inode = self.lookup(dev, path)?;
        let lo = Key(inode.id, XATTR_ITEM, 0);
        let hi = Key(inode.id, XATTR_ITEM, u64::MAX);
        let mut list = Vec::new();
        self.trees
            .walk(dev, inode.tree.root, lo, hi, &mut |_, item| {
                entries(item, |_, name, value| {
                    list.push(XattrPair {
                        name: String::from_utf8_lossy(name).into_owned(),
                        value: value.to_vec(),
                    });
                    Ok(())
                })?;
                Ok(true)
            })?;
        Ok(list)
    }
}

/// The API's 32-bit inode number, or 0 (no identity) beyond its range.
fn inode_number(id: u64) -> u32 {
    u32::try_from(id).unwrap_or(0)
}

/// Convert the stored device number to the API's `makedev(3)` layout.
fn device_number(rdev: u64) -> u32 {
    // The kernel stores its internal `dev_t`, major in the bits above
    // the 20-bit minor.
    let major = (rdev >> 20) as u32;
    let minor = (rdev & 0xf_ffff) as u32;
    crate::fs::devnum::encode_devnum(major, minor)
}

/// The name in an inode or root reference whose 16-bit name length is
/// at `off`, directly before the name.
fn ref_name(item: &[u8], off: usize) -> Option<String> {
    let len = usize::from(le16(item.get(off..off + 2)?, 0));
    let name = item.get(off + 2..off + 2 + len)?;
    (len != 0).then(|| String::from_utf8_lossy(name).into_owned())
}

/// Visit the directory entries packed into one DIR_ITEM, DIR_INDEX or
/// XATTR_ITEM payload as `(location, name, data)`.
fn entries(mut item: &[u8], mut visit: impl FnMut(Key, &[u8], &[u8]) -> Result<()>) -> Result<()> {
    while !item.is_empty() {
        let bad = || invalid("invalid directory item");
        let location = Key::decode(item).ok_or_else(bad)?;
        if item.len() < 30 {
            return Err(bad());
        }
        let data = usize::from(le16(item, 25));
        let len = usize::from(le16(item, 27));
        let name = item.get(30..30 + len).ok_or_else(bad)?;
        let value = item.get(30 + len..30 + len + data).ok_or_else(bad)?;
        if len == 0 {
            return Err(bad());
        }
        visit(location, name, value)?;
        item = &item[30 + len + data..];
    }
    Ok(())
}

/// Validate a directory entry of directory `dir` and classify its target.
fn child(dir: u64, location: Key, name: &[u8]) -> Result<Target> {
    if name.len() > 255 || matches!(name, b"." | b"..") || name.contains(&b'/') || name.contains(&0)
    {
        return Err(invalid("invalid directory entry name"));
    }
    match location.1 {
        INODE_ITEM if location.0 != dir => Ok(Target::Inode(location.0)),
        ROOT_ITEM => Ok(Target::Subvolume(location.0)),
        _ => Err(invalid("invalid directory entry")),
    }
}
