//! Native, read-only OpenZFS pool reader.
//!
//! A pool is opened from one member device ([`Zfs::open`]) or, for mirrors,
//! RAID-Z and multi-vdev pools, from several ([`Zfs::open_with`] with
//! [`Options::members`]); members are matched to the vdev tree by guid, in
//! any order, and a RAID-Z vdev is read through parity when members are
//! missing. The newest uberblock whose metadata reads back is used.
//!
//! The reader verifies every block checksum (fletcher2/4, SHA-256,
//! SHA-512/256, Skein, Edon-R, BLAKE3), falls back to ditto copies, follows
//! gang blocks and embedded block pointers, and decompresses lzjb, zle, lz4,
//! gzip (feature `gzip`) and zstd (feature `zstd`). Natively encrypted
//! datasets are read once a matching [`Key`] is supplied.
//!
//! The tree shown is that of one dataset (the pool's root filesystem unless
//! [`Options::dataset`] or [`Zfs::set_dataset`] says otherwise) with its
//! child datasets grafted in under their names: child filesystems as
//! directories, zvols as regular files holding the volume's bytes, and
//! datasets whose key is not loaded as empty directories.
//! [`Zfs::datasets`] enumerates every dataset and snapshot of the pool.
//!
//! Not read: dRAID vdevs, vdevs removed by device removal, RAID-Z vdevs
//! reshaped by expansion, redacted datasets and the intent log (a pool
//! that was not exported cleanly is read as of its last synced
//! transaction group). Cache (L2ARC) and spare devices are not pool members
//! and are rejected when opened on their own; a log device is only needed
//! for blocks stored on it, which a synced pool does not have.

mod cksum;
mod compress;
mod crypt;
mod nvlist;
mod pool;
mod vdev;
mod zap;

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, StatFs, XattrPair};
use crate::{Error, Result};

pub use crypt::Key;
use crypt::{DsKey, WrappedKey};
use nvlist::{Nv, NvList};
use pool::{Bp, Dnode, Objset, Pool};
use vdev::{Kind, Uberblock, Vdev};

readonly_filesystem!(Zfs, "zfs", xattrs);

fn bad(reason: &str) -> Error {
    Error::InvalidImage(format!("zfs: {reason}"))
}

/// Byte order of an on-disk structure. Pools keep the byte order of the
/// machine that wrote each block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum En {
    Le,
    Be,
}

impl En {
    /// The first two bytes of `b` (zero-extended if `b` is short).
    fn w16(self, b: &[u8]) -> u16 {
        let mut a = [0u8; 2];
        for (d, s) in a.iter_mut().zip(b) {
            *d = *s;
        }
        match self {
            En::Le => u16::from_le_bytes(a),
            En::Be => u16::from_be_bytes(a),
        }
    }
    fn w32(self, b: &[u8]) -> u32 {
        let mut a = [0u8; 4];
        for (d, s) in a.iter_mut().zip(b) {
            *d = *s;
        }
        match self {
            En::Le => u32::from_le_bytes(a),
            En::Be => u32::from_be_bytes(a),
        }
    }
    fn w64(self, b: &[u8]) -> u64 {
        let mut a = [0u8; 8];
        for (d, s) in a.iter_mut().zip(b) {
            *d = *s;
        }
        match self {
            En::Le => u64::from_le_bytes(a),
            En::Be => u64::from_be_bytes(a),
        }
    }
    fn at(buf: &[u8], off: usize, n: usize) -> Result<&[u8]> {
        off.checked_add(n)
            .and_then(|end| buf.get(off..end))
            .ok_or_else(|| bad("structure runs past its block"))
    }
    fn u16(self, buf: &[u8], off: usize) -> Result<u16> {
        Ok(self.w16(Self::at(buf, off, 2)?))
    }
    fn u32(self, buf: &[u8], off: usize) -> Result<u32> {
        Ok(self.w32(Self::at(buf, off, 4)?))
    }
    fn u64(self, buf: &[u8], off: usize) -> Result<u64> {
        Ok(self.w64(Self::at(buf, off, 8)?))
    }
    fn bytes64(self, v: u64) -> [u8; 8] {
        match self {
            En::Le => v.to_le_bytes(),
            En::Be => v.to_be_bytes(),
        }
    }
    fn bytes32(self, v: u32) -> [u8; 4] {
        match self {
            En::Le => v.to_le_bytes(),
            En::Be => v.to_be_bytes(),
        }
    }
    /// Store `v` in the first eight bytes of `b`.
    fn put64(self, b: &mut [u8], v: u64) {
        for (d, s) in b.iter_mut().zip(self.bytes64(v)) {
            *d = s;
        }
    }
}

/// Read-incompatible feature flags this reader understands. A pool with
/// any other active one is refused by name.
const FEATURES_FOR_READ: &[&str] = &[
    "com.delphix:hole_birth",
    "com.delphix:embedded_data",
    "com.delphix:extensible_dataset",
    "com.delphix:bookmarks",
    "com.delphix:head_errlog",
    "com.delphix:device_removal",
    "com.delphix:obsolete_counts",
    "com.datto:bookmark_v2",
    "com.datto:encryption",
    "com.joyent:multi_vdev_crash_dump",
    "com.klarasystems:vdev_zaps_v2",
    "org.illumos:lz4_compress",
    "org.illumos:sha512",
    "org.illumos:skein",
    "org.illumos:edonr",
    "org.openzfs:blake3",
    "org.open-zfs:large_blocks",
    "org.zfsonlinux:large_dnode",
    "org.freebsd:zstd_compress",
    "org.openzfs:zilsaxattr",
    "org.openzfs:longname",
    "com.klarasystems:large_microzap",
];

fn check_feature(name: &str) -> Result<()> {
    if FEATURES_FOR_READ.contains(&name) {
        return Ok(());
    }
    let what = match name {
        "org.openzfs:draid" => " (dRAID vdevs are not read)",
        "org.openzfs:raidz_expansion" => " (expanded RAID-Z layouts are not read)",
        "com.delphix:redacted_datasets" | "com.delphix:redaction_bookmarks" => {
            " (redacted datasets are not read)"
        }
        _ => "",
    };
    Err(Error::Unsupported(format!(
        "zfs: pool uses feature `{name}`{what}"
    )))
}

/// What the image cannot supply by itself.
#[derive(Default)]
pub struct Options {
    /// The pool's other member devices, in any order; each is matched to
    /// the vdev tree by the guid in its label.
    pub members: Vec<Box<dyn BlockDevice>>,
    /// Wrapping keys for encrypted datasets. Each encrypted dataset is
    /// unlocked by the first key that fits it.
    pub keys: Vec<Key>,
    /// Dataset or snapshot to present (`pool/fs`, `pool/fs@snap`); the
    /// pool's root dataset when `None`.
    pub dataset: Option<String>,
    /// Read blocks without verifying their checksums. For salvaging a
    /// damaged pool: what comes back may be garbage.
    pub skip_checksums: bool,
}

/// What kind of object set a dataset holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatasetKind {
    /// A ZPL filesystem.
    Filesystem,
    /// A zvol.
    Volume,
    /// Neither (never written, or a kind this reader does not know).
    Other,
}

/// One dataset or snapshot of the pool, as listed by [`Zfs::datasets`].
#[derive(Debug, Clone)]
pub struct DatasetInfo {
    /// Full name: `pool`, `pool/child`, `pool/child@snapshot`.
    pub name: String,
    pub kind: DatasetKind,
    pub snapshot: bool,
    /// For a clone, the snapshot it was cloned from.
    pub origin: Option<String>,
    /// Natively encrypted.
    pub encrypted: bool,
    /// Encrypted, and one of the supplied keys unwraps it.
    pub key_loaded: bool,
    pub guid: u64,
    /// Seconds since the epoch.
    pub creation_time: u64,
    pub referenced_bytes: u64,
}

// ───────────────────────────── ZPL attributes ─────────────────────────────

const SA_MAGIC: u32 = 0x2F_505A;
const OT_ZNODE: u8 = 17;
const OT_SA: u8 = 44;
const ZNODE_SIZE: usize = 264;

/// The ZPL attribute registry as created by every ZFS; a dataset's own
/// registry object overrides it.
const SA_DEFAULT: &[(&str, u16)] = &[
    ("ZPL_ATIME", 16),
    ("ZPL_MTIME", 16),
    ("ZPL_CTIME", 16),
    ("ZPL_CRTIME", 16),
    ("ZPL_GEN", 8),
    ("ZPL_MODE", 8),
    ("ZPL_SIZE", 8),
    ("ZPL_PARENT", 8),
    ("ZPL_LINKS", 8),
    ("ZPL_XATTR", 8),
    ("ZPL_RDEV", 8),
    ("ZPL_FLAGS", 8),
    ("ZPL_UID", 8),
    ("ZPL_GID", 8),
    ("ZPL_PAD", 32),
    ("ZPL_ZNODE_ACL", 88),
    ("ZPL_DACL_COUNT", 8),
    ("ZPL_SYMLINK", 0),
    ("ZPL_SCANSTAMP", 32),
    ("ZPL_DACL_ACES", 0),
    ("ZPL_DXATTR", 0),
    ("ZPL_PROJID", 8),
];

/// A dataset's system-attribute tables.
#[derive(Default)]
struct Sa {
    /// Attribute number → registered length (0 = variable).
    lens: HashMap<u16, u16>,
    names: HashMap<String, u16>,
    layouts: HashMap<u16, Vec<u16>>,
}

impl Sa {
    fn id(&self, name: &str) -> Option<u16> {
        self.names.get(name).copied()
    }

    /// Split an SA buffer (bonus or spill block) into its attributes.
    fn parse<'a>(&self, buf: &'a [u8], en: En, out: &mut Vec<(u16, &'a [u8])>) -> Result<()> {
        if en.u32(buf, 0)? != SA_MAGIC {
            return Err(bad("bad system-attribute header"));
        }
        let info = en.u16(buf, 4)?;
        let hdr = usize::from(info >> 10) * 8;
        let layout = match info & 0x3ff {
            0 => 1,
            n => n,
        };
        if hdr < 8 || hdr > buf.len() {
            return Err(bad("bad system-attribute header size"));
        }
        let attrs = self
            .layouts
            .get(&layout)
            .ok_or_else(|| bad(&format!("unknown system-attribute layout {layout}")))?;
        let mut off = hdr;
        let mut var = 6usize;
        for &id in attrs {
            let mut len = usize::from(
                *self
                    .lens
                    .get(&id)
                    .ok_or_else(|| bad(&format!("unregistered system attribute {id}")))?,
            );
            if len == 0 {
                if var + 2 > hdr {
                    return Err(bad("system-attribute lengths overrun the header"));
                }
                len = usize::from(en.u16(buf, var)?);
                var += 2;
            }
            out.push((id, En::at(buf, off, len)?));
            off += len.next_multiple_of(8);
        }
        Ok(())
    }
}

struct Inode {
    obj: u64,
    dn: Dnode,
    mode: u64,
    size: u64,
    uid: u64,
    gid: u64,
    links: u64,
    rdev: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    /// Object number of the hidden xattr directory, or 0.
    xattr_dir: u64,
    /// Symlink target kept in the attributes.
    symlink: Option<Vec<u8>>,
    /// Packed nvlist of SA-based xattrs.
    dxattr: Option<Vec<u8>>,
}

const S_IFMT: u64 = 0o170000;

/// Major and minor of a stored device number. The pool does not say which
/// system wrote it and each keeps its own `dev_t` there, so the encoding is
/// told apart by magnitude: illumos puts the major above bit 32, Linux
/// above bit 20, and FreeBSD keeps small numbers as `major << 8 | minor`.
fn split_rdev(v: u64) -> (u32, u32) {
    if v >> 32 != 0 {
        ((v >> 32) as u32, v as u32)
    } else if v >> 20 != 0 {
        ((v >> 20) as u32, v as u32 & 0xf_ffff)
    } else {
        (
            (v >> 8) as u32 & 0xff,
            (v & 0xff) as u32 | (v & 0xf_0000) as u32,
        )
    }
}

impl Inode {
    fn kind(&self) -> EntryKind {
        match self.mode & S_IFMT {
            0o100000 => EntryKind::Regular,
            0o040000 => EntryKind::Dir,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => EntryKind::Unknown,
        }
    }

    fn attrs(&self) -> FileAttrs {
        let kind = self.kind();
        let rdev = if matches!(kind, EntryKind::Char | EntryKind::Block) {
            let (major, minor) = split_rdev(self.rdev);
            crate::fs::devnum::encode_devnum(major, minor)
        } else {
            0
        };
        FileAttrs {
            kind,
            mode: (self.mode & 0o7777) as u16,
            uid: self.uid as u32,
            gid: self.gid as u32,
            size: self.size,
            blocks: self.dn.used / 512,
            nlink: u32::try_from(self.links).unwrap_or(u32::MAX),
            atime: self.atime as u32,
            mtime: self.mtime as u32,
            ctime: self.ctime as u32,
            rdev,
            inode: self.obj as u32,
        }
    }
}

// ───────────────────────────── datasets ─────────────────────────────

enum Content {
    Zpl {
        root: u64,
        sa: Sa,
    },
    Volume {
        size: u64,
    },
    /// Encrypted and no supplied key fits.
    Locked,
    Other,
}

/// An opened dataset.
struct Mount {
    name: String,
    os: Option<Objset>,
    content: Content,
    /// Child datasets: name and DSL directory object.
    children: Vec<(String, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    /// The root of dataset `.0`: its root directory, or the volume itself.
    Root(usize),
    /// Object `.1` of dataset `.0`.
    Obj(usize, u64),
    /// Synthetic directory holding a volume opened as the top dataset.
    VolDir(usize),
}

/// Result of a path lookup.
pub struct Entry {
    /// Attributes of the object.
    pub attrs: FileAttrs,
}

const DT_DIR: u64 = 4;
const DT_REG: u64 = 8;
/// Limits on what a crafted pool can make the reader hold or visit.
const MAX_DATASETS: usize = 100_000;
const MAX_DATASET_DEPTH: usize = 64;
const MAX_SYMLINK: u64 = 64 * 1024;
const MAX_XATTR_BYTES: u64 = 64 << 20;
const MAX_UBERBLOCK_TRIES: usize = 16;

/// Read-only handle on an OpenZFS pool.
pub struct Zfs {
    pool: Pool,
    mos: Objset,
    name: String,
    guid: u64,
    version: u64,
    txg: u64,
    big_endian: bool,
    root_dir: u64,
    keys: Vec<Key>,
    mounts: Vec<Mount>,
    /// DSL directory object → index into `mounts`.
    mounted: HashMap<u64, usize>,
    top: Node,
    /// Guids of pool members that were not supplied.
    missing: Vec<u64>,
    /// Usable pool capacity in bytes.
    capacity: u64,
    used: u64,
}

/// Quick signature test: does `dev` carry a ZFS vdev label?
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    vdev::probe(dev)
}

/// Read the (pool GUID, leaf vdev GUID) from this member's newest valid label.
/// Unlike opening the pool, this does not require any other devices to be present.
pub fn member_identity(dev: &mut dyn BlockDevice) -> Result<Option<(u64, u64)>> {
    if !probe(dev)? {
        return Ok(None);
    }
    let labels = vdev::read_labels(dev);
    Ok(labels
        .iter()
        .max_by_key(|label| label.nv.u64("txg").unwrap_or(0))
        .and_then(|label| Some((label.nv.u64("pool_guid")?, label.nv.u64("guid")?))))
}

/// The best (newest) label of a device and what it says.
struct DevLabel {
    nv: NvList,
    txg: u64,
}

fn best_label(labels: &[vdev::Label]) -> Option<DevLabel> {
    labels
        .iter()
        .map(|l| DevLabel {
            nv: l.nv.clone(),
            txg: l.nv.u64("txg").unwrap_or(0),
        })
        .max_by_key(|l| l.txg)
}

fn dsl_field(dn: &Dnode, off: usize) -> Result<u64> {
    dn.en.u64(&dn.bonus, off)
}

impl Zfs {
    /// Open a pool held on a single device (or readable from this one
    /// member alone).
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open a pool from `dev` plus the member devices, keys and dataset
    /// choice in `opts`.
    pub fn open_with(dev: &mut dyn BlockDevice, opts: Options) -> Result<Self> {
        let Options {
            mut members,
            keys,
            dataset,
            skip_checksums,
        } = opts;
        let labels = vdev::read_labels(dev);
        let first = best_label(&labels).ok_or_else(|| bad("no valid vdev label"))?;
        let pool_guid = first
            .nv
            .u64("pool_guid")
            .ok_or_else(|| match first.nv.u64("state") {
                Some(3) => {
                    Error::Unsupported("zfs: device is a hot spare, not a pool member".into())
                }
                Some(4) => Error::Unsupported(
                    "zfs: device is an L2ARC cache device, which holds no pool data".into(),
                ),
                _ => bad("label names no pool"),
            })?;
        if first.nv.list("vdev_tree").is_none() {
            return Err(bad("label without a vdev tree"));
        }
        let version = first.nv.u64("version").unwrap_or(0);
        if !(1..=28).contains(&version) && version != 5000 {
            return Err(Error::Unsupported(format!("zfs: pool version {version}")));
        }
        if let Some(features) = first.nv.list("features_for_read") {
            for (name, _) in &features.0 {
                check_feature(name)?;
            }
        }
        let name = first.nv.str("name").unwrap_or("").to_string();

        // Gather every device's label: leaf guid → slot, and the newest
        // description of each top-level vdev.
        let mut slots: HashMap<u64, usize> = HashMap::new();
        let mut trees: HashMap<u64, (u64, NvList)> = HashMap::new();
        let mut ubers: Vec<Uberblock> = Vec::new();
        let mut note = |slot: usize,
                        label: DevLabel,
                        labels: &[vdev::Label],
                        d: &mut dyn BlockDevice,
                        ubers: &mut Vec<Uberblock>| {
            let Some(tree) = label.nv.list("vdev_tree") else {
                return;
            };
            if let Some(guid) = label.nv.u64("guid") {
                slots.entry(guid).or_insert(slot);
            }
            let ashift = tree
                .u64("ashift")
                .filter(|a| (9..=16).contains(a))
                .unwrap_or(9);
            vdev::read_uberblocks(d, labels, ashift as u32, ubers);
            let id = tree.u64("id").unwrap_or(0);
            match trees.get(&id) {
                Some((txg, _)) if *txg >= label.txg => {}
                _ => {
                    trees.insert(id, (label.txg, tree.clone()));
                }
            }
        };
        note(0, first, &labels, dev, &mut ubers);
        for (i, member) in members.iter_mut().enumerate() {
            let labels = vdev::read_labels(member.as_mut());
            let label = best_label(&labels).ok_or_else(|| {
                Error::InvalidArgument(format!("zfs: member device {i} has no valid vdev label"))
            })?;
            match label.nv.u64("pool_guid") {
                Some(g) if g == pool_guid => {}
                // Spares and cache devices carry no pool data.
                None => continue,
                Some(_) => {
                    return Err(Error::InvalidArgument(format!(
                        "zfs: member device {i} belongs to a different pool"
                    )));
                }
            }
            note(i + 1, label, &labels, member.as_mut(), &mut ubers);
        }
        let slot_of = |guid: u64| slots.get(&guid).copied();
        let mut tops = HashMap::new();
        for (id, (_, tree)) in &trees {
            tops.insert(*id, Vdev::from_nv(tree, &slot_of, 9, 0)?);
        }

        ubers.sort_by_key(|u| core::cmp::Reverse((u.txg, u.timestamp)));
        ubers.dedup_by_key(|u| u.txg);
        if ubers.is_empty() {
            return Err(bad("no valid uberblock"));
        }
        let mut pool = Pool::new(members, tops);
        pool.verify = !skip_checksums;
        let mut failure = None;
        for ub in ubers.iter().take(MAX_UBERBLOCK_TRIES) {
            match Self::load(&mut pool, dev, ub, &slot_of) {
                Ok((mos, root_dir, missing, capacity)) => {
                    let mut fs = Zfs {
                        pool,
                        mos,
                        name,
                        guid: pool_guid,
                        version: ub.version,
                        txg: ub.txg,
                        big_endian: ub.en == En::Be,
                        root_dir,
                        keys,
                        mounts: Vec::new(),
                        mounted: HashMap::new(),
                        top: Node::Root(0),
                        missing,
                        capacity,
                        used: 0,
                    };
                    let root = fs.dir(dev, root_dir)?;
                    fs.used = dsl_field(&root, 40)?;
                    let target = dataset.unwrap_or_else(|| fs.name.clone());
                    fs.set_dataset(dev, &target)?;
                    return Ok(fs);
                }
                // A missing device or an unsupported feature is not cured
                // by an older transaction group.
                Err(e @ (Error::Unsupported(_) | Error::InvalidArgument(_))) => return Err(e),
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        Err(failure.unwrap_or_else(|| bad("no readable uberblock")))
    }

    /// Bring up the MOS from one uberblock.
    fn load(
        pool: &mut Pool,
        dev: &mut dyn BlockDevice,
        ub: &Uberblock,
        slot_of: &dyn Fn(u64) -> Option<usize>,
    ) -> Result<(Objset, u64, Vec<u64>, u64)> {
        if !(1..=28).contains(&ub.version) && ub.version != 5000 {
            return Err(Error::Unsupported(format!(
                "zfs: pool version {}",
                ub.version
            )));
        }
        pool.salt = None;
        let rootbp = Bp::parse(&ub.rootbp, ub.en)?;
        let mos = pool.objset(dev, &rootbp, None)?;
        let dir = pool.dnode(dev, &mos, 1)?;
        if let Some(e) = pool.zap_lookup(dev, &mos, &dir, b"org.illumos:checksum_salt")?
            && let Ok(salt) = <[u8; 32]>::try_from(e.value.as_slice())
        {
            pool.salt = Some(salt);
        }
        if let Some(e) = pool.zap_lookup(dev, &mos, &dir, b"features_for_read")? {
            let features = pool.dnode(dev, &mos, e.first())?;
            for f in pool.zap_list(dev, &mos, &features)? {
                if f.first() != 0 {
                    check_feature(&String::from_utf8_lossy(&f.name))?;
                }
            }
        }
        let root_dir = pool
            .zap_lookup(dev, &mos, &dir, b"root_dataset")?
            .ok_or_else(|| bad("pool without a root dataset"))?
            .first();

        // The MOS copy of the pool configuration names every top-level
        // vdev, including those none of the supplied labels describe.
        if let Some(e) = pool.zap_lookup(dev, &mos, &dir, b"config")? {
            let obj = pool.dnode(dev, &mos, e.first())?;
            let len = obj.en.u64(&obj.bonus, 0).unwrap_or(0);
            if (4..=4 << 20).contains(&len) {
                let mut packed = vec![0u8; len as usize];
                pool.read_obj(dev, &obj, None, 0, &mut packed)?;
                if let Some(tree) = nvlist::parse(&packed)
                    .ok()
                    .as_ref()
                    .and_then(|c| c.list("vdev_tree"))
                {
                    for (i, child) in tree.lists("children").iter().enumerate() {
                        let id = child.u64("id").unwrap_or(i as u64);
                        if let Ok(v) = Vdev::from_nv(child, slot_of, 9, 0) {
                            pool.tops.insert(id, v);
                        }
                    }
                }
            }
        }
        let mut missing = Vec::new();
        let mut capacity = 0u64;
        for top in pool.tops.values() {
            if !top.is_log {
                top.missing_leaves(&mut missing);
            }
            if top.is_log {
                continue;
            }
            capacity = capacity.saturating_add(match top.kind {
                Kind::Raidz { nparity } => {
                    let n = top.children.len() as u64;
                    top.asize / n * (n - nparity as u64)
                }
                Kind::Unreadable(_) => 0,
                _ => top.asize,
            });
        }
        missing.sort_unstable();
        Ok((mos, root_dir, missing, capacity))
    }

    /// Pool name.
    pub fn pool_name(&self) -> &str {
        &self.name
    }

    /// Pool guid.
    pub fn pool_guid(&self) -> u64 {
        self.guid
    }

    /// On-disk pool version (5000 for feature-flag pools).
    pub fn pool_version(&self) -> u64 {
        self.version
    }

    /// Transaction group of the uberblock in use.
    pub fn txg(&self) -> u64 {
        self.txg
    }

    /// Whether the uberblock in use was written by a big-endian machine.
    /// Either byte order is read; blocks carry their own.
    pub fn is_big_endian(&self) -> bool {
        self.big_endian
    }

    /// Name of the dataset or snapshot whose tree is presented.
    pub fn dataset(&self) -> &str {
        match self.top {
            Node::Root(m) | Node::Obj(m, _) | Node::VolDir(m) => {
                self.mounts.get(m).map_or("", |m| m.name.as_str())
            }
        }
    }

    /// Guids of the pool's data devices that were not supplied. Blocks
    /// that live only on them cannot be read.
    pub fn missing_devices(&self) -> &[u64] {
        &self.missing
    }

    /// Supply another wrapping key; datasets it unlocks become readable.
    pub fn add_key(&mut self, dev: &mut dyn BlockDevice, key: Key) -> Result<()> {
        self.keys.push(key);
        let current = self.dataset().to_string();
        self.set_dataset(dev, &current)
    }

    fn dir(&mut self, dev: &mut dyn BlockDevice, obj: u64) -> Result<Dnode> {
        let dn = self.pool.dnode(dev, &self.mos, obj)?;
        if dn.bonus.len() < 256 {
            return Err(bad("object is not a DSL directory"));
        }
        Ok(dn)
    }

    fn ds(&mut self, dev: &mut dyn BlockDevice, obj: u64) -> Result<Dnode> {
        let dn = self.pool.dnode(dev, &self.mos, obj)?;
        if dn.bonus.len() < 320 {
            return Err(bad("object is not a DSL dataset"));
        }
        Ok(dn)
    }

    /// Child datasets of DSL directory `dir`: name and directory object.
    fn child_dirs(&mut self, dev: &mut dyn BlockDevice, dir: &Dnode) -> Result<Vec<(String, u64)>> {
        let zap = dsl_field(dir, 32)?;
        if zap == 0 {
            return Ok(Vec::new());
        }
        let dn = self.pool.dnode(dev, &self.mos, zap)?;
        let mut out: Vec<(String, u64)> = self
            .pool
            .zap_list(dev, &self.mos, &dn)?
            .into_iter()
            .map(|e| (String::from_utf8_lossy(&e.name).into_owned(), e.first()))
            // `$MOS`, `$FREE`, `$ORIGIN` and `%recv` are internal.
            .filter(|(n, _)| !n.starts_with('$') && !n.starts_with('%'))
            .collect();
        out.sort();
        Ok(out)
    }

    /// Snapshots of head dataset `ds`: name and dataset object.
    fn snapshots(&mut self, dev: &mut dyn BlockDevice, ds: &Dnode) -> Result<Vec<(String, u64)>> {
        let zap = dsl_field(ds, 32)?;
        if zap == 0 {
            return Ok(Vec::new());
        }
        let dn = self.pool.dnode(dev, &self.mos, zap)?;
        let mut out: Vec<(String, u64)> = self
            .pool
            .zap_list(dev, &self.mos, &dn)?
            .into_iter()
            .map(|e| (String::from_utf8_lossy(&e.name).into_owned(), e.first()))
            .collect();
        out.sort();
        Ok(out)
    }

    /// The wrapped key of DSL directory `dir`, if it is encrypted.
    fn wrapped_key(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir: &Dnode,
    ) -> Result<Option<WrappedKey>> {
        let Some(e) = self
            .pool
            .zap_lookup(dev, &self.mos, dir, b"com.datto:crypto_key_obj")?
        else {
            return Ok(None);
        };
        let dn = self.pool.dnode(dev, &self.mos, e.first())?;
        let mut fields: HashMap<Vec<u8>, zap::ZapEntry> = self
            .pool
            .zap_list(dev, &self.mos, &dn)?
            .into_iter()
            .map(|e| (e.name.clone(), e))
            .collect();
        let num = |name: &str| fields.get(name.as_bytes()).map_or(0, |e| e.first());
        let (suite, guid, version) = (
            num("DSL_CRYPTO_SUITE"),
            num("DSL_CRYPTO_GUID"),
            num("DSL_CRYPTO_VERSION"),
        );
        let (keyformat, salt, iters) = (num("keyformat"), num("pbkdf2salt"), num("pbkdf2iters"));
        let mut bytes = |name: &str| {
            fields
                .remove(name.as_bytes())
                .map(|e| e.value)
                .ok_or_else(|| bad(&format!("crypto key object lacks {name}")))
        };
        Ok(Some(WrappedKey {
            suite,
            guid,
            version,
            iv: bytes("DSL_CRYPTO_IV")?,
            mac: bytes("DSL_CRYPTO_MAC")?,
            master: bytes("DSL_CRYPTO_MASTER_KEY_1")?,
            hmac: bytes("DSL_CRYPTO_HMAC_KEY_1")?,
            keyformat,
            salt,
            iters,
        }))
    }

    /// Unwrap the key of `dir` with the supplied keys. `Ok(None)` when the
    /// directory is not encrypted; `Ok(Some(None))` when it stays locked.
    fn unlock(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir: &Dnode,
    ) -> Result<Option<Option<Arc<DsKey>>>> {
        let Some(wrapped) = self.wrapped_key(dev, dir)? else {
            return Ok(None);
        };
        for key in &self.keys {
            if let Some(k) = wrapped.unwrap(key)? {
                return Ok(Some(Some(Arc::new(k))));
            }
        }
        Ok(Some(None))
    }

    /// Resolve a dataset name to its DSL directory and, for a snapshot,
    /// its dataset object.
    fn resolve_dataset(
        &mut self,
        dev: &mut dyn BlockDevice,
        name: &str,
    ) -> Result<(u64, Option<u64>)> {
        let unknown = || Error::InvalidArgument(format!("zfs: no dataset named `{name}`"));
        let (path, snap) = match name.split_once('@') {
            Some((p, s)) => (p, Some(s)),
            None => (name, None),
        };
        let mut parts = path.split('/');
        if parts.next() != Some(self.name.as_str()) {
            return Err(unknown());
        }
        let mut dir_obj = self.root_dir;
        for part in parts {
            let dir = self.dir(dev, dir_obj)?;
            let zap = dsl_field(&dir, 32)?;
            if zap == 0 {
                return Err(unknown());
            }
            let dn = self.pool.dnode(dev, &self.mos, zap)?;
            dir_obj = self
                .pool
                .zap_lookup(dev, &self.mos, &dn, part.as_bytes())?
                .ok_or_else(unknown)?
                .first();
        }
        let Some(snap) = snap else {
            return Ok((dir_obj, None));
        };
        let dir = self.dir(dev, dir_obj)?;
        let head = self.ds(dev, dsl_field(&dir, 8)?)?;
        let zap = dsl_field(&head, 32)?;
        if zap == 0 {
            return Err(unknown());
        }
        let dn = self.pool.dnode(dev, &self.mos, zap)?;
        let ds = self
            .pool
            .zap_lookup(dev, &self.mos, &dn, snap.as_bytes())?
            .ok_or_else(unknown)?
            .first();
        Ok((dir_obj, Some(ds)))
    }

    /// Present the tree of dataset or snapshot `name` (`pool/fs[@snap]`).
    pub fn set_dataset(&mut self, dev: &mut dyn BlockDevice, name: &str) -> Result<()> {
        let (dir_obj, snap) = self.resolve_dataset(dev, name)?;
        let mut mounts = std::mem::take(&mut self.mounts);
        let mut mounted = std::mem::take(&mut self.mounted);
        let old_top = self.top;
        match self.mount(dev, dir_obj, snap, name.to_string()) {
            Ok(m) => {
                self.top = match self.mounts[m].content {
                    Content::Volume { .. } => Node::VolDir(m),
                    Content::Locked => {
                        self.mounts = mounts;
                        self.mounted = mounted;
                        self.top = old_top;
                        return Err(Error::InvalidArgument(format!(
                            "zfs: dataset `{name}` is encrypted and no supplied key unlocks it"
                        )));
                    }
                    _ => Node::Root(m),
                };
                Ok(())
            }
            Err(e) => {
                std::mem::swap(&mut self.mounts, &mut mounts);
                std::mem::swap(&mut self.mounted, &mut mounted);
                self.top = old_top;
                Err(e)
            }
        }
    }

    /// Open the dataset of DSL directory `dir_obj` (or its snapshot
    /// `snap`) and return its index.
    fn mount(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_obj: u64,
        snap: Option<u64>,
        name: String,
    ) -> Result<usize> {
        if self.mounts.len() >= MAX_DATASETS {
            return Err(bad("too many datasets"));
        }
        if snap.is_none() && self.mounted.contains_key(&dir_obj) {
            return Err(bad("dataset hierarchy loops"));
        }
        let dir = self.dir(dev, dir_obj)?;
        let ds = self.ds(dev, snap.unwrap_or(dsl_field(&dir, 8)?))?;
        let bp = Bp::parse(En::at(&ds.bonus, 128, 128)?, ds.en)?;
        let children = if snap.is_none() {
            self.child_dirs(dev, &dir)?
        } else {
            Vec::new()
        };
        let (os, content) = match self.unlock(dev, &dir)? {
            Some(None) => (None, Content::Locked),
            _ if bp.is_hole() => (None, Content::Other),
            key => {
                let os = self.pool.objset(dev, &bp, key.flatten())?;
                let content = self.content(dev, &os)?;
                (Some(os), content)
            }
        };
        let idx = self.mounts.len();
        self.mounts.push(Mount {
            name,
            os,
            content,
            children,
        });
        if snap.is_none() {
            self.mounted.insert(dir_obj, idx);
        }
        Ok(idx)
    }

    fn content(&mut self, dev: &mut dyn BlockDevice, os: &Objset) -> Result<Content> {
        const OST_ZFS: u64 = 2;
        const OST_ZVOL: u64 = 3;
        match os.kind {
            OST_ZFS => {
                let master = self.pool.dnode(dev, os, 1)?;
                let root = self
                    .pool
                    .zap_lookup(dev, os, &master, b"ROOT")?
                    .ok_or_else(|| bad("filesystem without a root directory"))?
                    .first();
                let mut sa = Sa::default();
                for (i, (name, len)) in SA_DEFAULT.iter().enumerate() {
                    sa.names.insert((*name).to_string(), i as u16);
                    sa.lens.insert(i as u16, *len);
                }
                if let Some(e) = self.pool.zap_lookup(dev, os, &master, b"SA_ATTRS")? {
                    let sa_master = self.pool.dnode(dev, os, e.first())?;
                    if let Some(e) = self.pool.zap_lookup(dev, os, &sa_master, b"REGISTRY")? {
                        let dn = self.pool.dnode(dev, os, e.first())?;
                        for e in self.pool.zap_list(dev, os, &dn)? {
                            let v = e.first();
                            let id = (v & 0xffff) as u16;
                            sa.lens.insert(id, (v >> 24 & 0xffff) as u16);
                            sa.names
                                .insert(String::from_utf8_lossy(&e.name).into_owned(), id);
                        }
                    }
                    if let Some(e) = self.pool.zap_lookup(dev, os, &sa_master, b"LAYOUTS")? {
                        let dn = self.pool.dnode(dev, os, e.first())?;
                        for e in self.pool.zap_list(dev, os, &dn)? {
                            let Some(num) = std::str::from_utf8(&e.name)
                                .ok()
                                .and_then(|s| s.parse::<u16>().ok())
                            else {
                                continue;
                            };
                            if e.intlen != 2 {
                                continue;
                            }
                            let attrs = e
                                .value
                                .chunks_exact(2)
                                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                                .collect();
                            sa.layouts.insert(num, attrs);
                        }
                    }
                }
                Ok(Content::Zpl { root, sa })
            }
            OST_ZVOL => {
                let props = self.pool.dnode(dev, os, 2)?;
                let size = self
                    .pool
                    .zap_lookup(dev, os, &props, b"size")?
                    .ok_or_else(|| bad("volume without a size"))?
                    .first();
                Ok(Content::Volume { size })
            }
            _ => Ok(Content::Other),
        }
    }

    /// Every dataset and snapshot of the pool, parents before children.
    pub fn datasets(&mut self, dev: &mut dyn BlockDevice) -> Result<Vec<DatasetInfo>> {
        let mut out = Vec::new();
        let mut by_obj: HashMap<u64, usize> = HashMap::new();
        let mut origins: Vec<(usize, u64)> = Vec::new();
        let mut seen = HashSet::new();
        let mut stack = vec![(self.root_dir, self.name.clone(), 0usize)];
        while let Some((dir_obj, name, depth)) = stack.pop() {
            if !seen.insert(dir_obj) || depth > MAX_DATASET_DEPTH {
                return Err(bad("dataset hierarchy loops"));
            }
            if out.len() >= MAX_DATASETS {
                return Err(bad("too many datasets"));
            }
            let dir = self.dir(dev, dir_obj)?;
            let lock = self.unlock(dev, &dir)?;
            let (encrypted, key_loaded) = (lock.is_some(), matches!(lock, Some(Some(_))));
            let head_obj = dsl_field(&dir, 8)?;
            let head = self.ds(dev, head_obj)?;
            let origin = dsl_field(&dir, 24)?;
            let mut versions = vec![(name.clone(), head_obj, false)];
            for (snap, obj) in self.snapshots(dev, &head)? {
                versions.push((format!("{name}@{snap}"), obj, true));
            }
            for (full, obj, snapshot) in versions {
                if out.len() >= MAX_DATASETS {
                    return Err(bad("too many datasets"));
                }
                let ds = self.ds(dev, obj)?;
                let bp = Bp::parse(En::at(&ds.bonus, 128, 128)?, ds.en)?;
                // The object set header is never encrypted, so the kind is
                // known even for a locked dataset.
                let kind = if bp.is_hole() {
                    DatasetKind::Other
                } else {
                    match self.pool.objset(dev, &bp, None)?.kind {
                        2 => DatasetKind::Filesystem,
                        3 => DatasetKind::Volume,
                        _ => DatasetKind::Other,
                    }
                };
                if origin != 0 && !snapshot {
                    origins.push((out.len(), origin));
                }
                by_obj.insert(obj, out.len());
                out.push(DatasetInfo {
                    name: full,
                    kind,
                    snapshot,
                    origin: None,
                    encrypted,
                    key_loaded,
                    guid: dsl_field(&ds, 112)?,
                    creation_time: dsl_field(&ds, 48)?,
                    referenced_bytes: dsl_field(&ds, 72)?,
                });
            }
            let mut kids = self.child_dirs(dev, &dir)?;
            kids.reverse();
            for (child, obj) in kids {
                stack.push((obj, format!("{name}/{child}"), depth + 1));
            }
        }
        for (idx, origin) in origins {
            if let Some(&o) = by_obj.get(&origin) {
                out[idx].origin = Some(out[o].name.clone());
            }
        }
        Ok(out)
    }

    // ───────────────────────────── ZPL ─────────────────────────────

    fn inode(&mut self, dev: &mut dyn BlockDevice, m: usize, obj: u64) -> Result<Inode> {
        let mount = self.mounts.get(m).ok_or_else(|| bad("stale dataset"))?;
        let (Some(os), Content::Zpl { sa, .. }) = (&mount.os, &mount.content) else {
            return Err(bad("dataset is not a filesystem"));
        };
        let dn = self.pool.dnode(dev, os, obj)?;
        let en = dn.en;
        let mut ino = Inode {
            obj,
            mode: 0,
            size: 0,
            uid: 0,
            gid: 0,
            links: 0,
            rdev: 0,
            atime: 0,
            mtime: 0,
            ctime: 0,
            xattr_dir: 0,
            symlink: None,
            dxattr: None,
            dn,
        };
        match ino.dn.bonustype {
            OT_ZNODE => {
                let b = &ino.dn.bonus;
                ino.atime = en.u64(b, 0)?;
                ino.mtime = en.u64(b, 16)?;
                ino.ctime = en.u64(b, 32)?;
                ino.mode = en.u64(b, 72)?;
                ino.size = en.u64(b, 80)?;
                ino.links = en.u64(b, 96)?;
                ino.xattr_dir = en.u64(b, 104)?;
                ino.rdev = en.u64(b, 112)?;
                ino.uid = en.u64(b, 128)?;
                ino.gid = en.u64(b, 136)?;
                if b.len() < ZNODE_SIZE {
                    return Err(bad("short znode"));
                }
                if ino.mode & S_IFMT == 0o120000 && ino.size <= (b.len() - ZNODE_SIZE) as u64 {
                    ino.symlink = Some(b[ZNODE_SIZE..ZNODE_SIZE + ino.size as usize].to_vec());
                }
            }
            OT_SA => {
                let spill = match &ino.dn.spill {
                    Some(bp) => {
                        Some((self.pool.read_bp(dev, bp, os.key.as_deref())?, bp.data_en()))
                    }
                    None => None,
                };
                let mut attrs = Vec::new();
                sa.parse(&ino.dn.bonus, en, &mut attrs)?;
                if let Some((data, spill_en)) = &spill {
                    // Bonus and spill are separate blocks, each in its own
                    // byte order; fold the spill's values into ours below
                    // by reading them with that order.
                    let before = attrs.len();
                    sa.parse(data, *spill_en, &mut attrs)?;
                    if *spill_en != en
                        && attrs[before..].iter().any(|(id, _)| {
                            Some(*id) != sa.id("ZPL_SYMLINK") && Some(*id) != sa.id("ZPL_DXATTR")
                        })
                    {
                        return Err(Error::Unsupported(
                            "zfs: spill block in the other byte order with numeric attributes"
                                .into(),
                        ));
                    }
                }
                let find = |name: &str| {
                    let id = sa.id(name)?;
                    attrs.iter().find(|(i, _)| *i == id).map(|(_, v)| *v)
                };
                let num = |name: &str| find(name).map_or(0, |v| en.w64(v));
                ino.mode = num("ZPL_MODE");
                ino.size = num("ZPL_SIZE");
                ino.uid = num("ZPL_UID");
                ino.gid = num("ZPL_GID");
                ino.links = num("ZPL_LINKS");
                ino.rdev = num("ZPL_RDEV");
                ino.atime = num("ZPL_ATIME");
                ino.mtime = num("ZPL_MTIME");
                ino.ctime = num("ZPL_CTIME");
                ino.xattr_dir = num("ZPL_XATTR");
                ino.symlink = find("ZPL_SYMLINK").map(<[u8]>::to_vec);
                ino.dxattr = find("ZPL_DXATTR").map(<[u8]>::to_vec);
            }
            other => {
                return Err(bad(&format!(
                    "object {obj} has no file attributes (bonus type {other})"
                )));
            }
        }
        Ok(ino)
    }

    fn zpl_root(&self, m: usize) -> Option<u64> {
        match self.mounts.get(m)?.content {
            Content::Zpl { root, .. } => Some(root),
            _ => None,
        }
    }

    /// Index of the mount for child dataset `name` of mount `m`.
    fn child_mount(
        &mut self,
        dev: &mut dyn BlockDevice,
        m: usize,
        name: &str,
    ) -> Result<Option<usize>> {
        let Some(mount) = self.mounts.get(m) else {
            return Ok(None);
        };
        let Some(&(_, dir_obj)) = mount.children.iter().find(|(n, _)| n == name) else {
            return Ok(None);
        };
        if let Some(&idx) = self.mounted.get(&dir_obj) {
            // Already open: fine if it is this very child, a loop otherwise.
            let expect = format!("{}/{name}", mount.name);
            return if self.mounts[idx].name == expect {
                Ok(Some(idx))
            } else {
                Err(bad("dataset hierarchy loops"))
            };
        }
        let full = format!("{}/{name}", mount.name);
        if full.split('/').count() > MAX_DATASET_DEPTH {
            return Err(bad("dataset hierarchy too deep"));
        }
        self.mount(dev, dir_obj, None, full).map(Some)
    }

    fn dir_lookup(
        &mut self,
        dev: &mut dyn BlockDevice,
        m: usize,
        dir: u64,
        name: &str,
    ) -> Result<Option<Node>> {
        let ino = self.inode(dev, m, dir)?;
        if ino.kind() != EntryKind::Dir {
            return Err(Error::InvalidArgument("zfs: not a directory".into()));
        }
        let Some(os) = self.mounts.get(m).and_then(|x| x.os.as_ref()) else {
            return Ok(None);
        };
        Ok(self
            .pool
            .zap_lookup(dev, os, &ino.dn, name.as_bytes())?
            .map(|e| Node::Obj(m, e.first() & 0xffff_ffff_ffff)))
    }

    fn child(&mut self, dev: &mut dyn BlockDevice, node: Node, name: &str) -> Result<Option<Node>> {
        match node {
            Node::VolDir(m) => {
                Ok((volume_name(&self.mounts[m].name) == name).then_some(Node::Root(m)))
            }
            Node::Root(m) => {
                if let Some(idx) = self.child_mount(dev, m, name)? {
                    return Ok(Some(Node::Root(idx)));
                }
                match self.mounts.get(m).map(|x| &x.content) {
                    Some(Content::Zpl { root, .. }) => {
                        let root = *root;
                        self.dir_lookup(dev, m, root, name)
                    }
                    Some(Content::Volume { .. }) => {
                        Err(Error::InvalidArgument("zfs: not a directory".into()))
                    }
                    _ => Ok(None),
                }
            }
            Node::Obj(m, obj) => self.dir_lookup(dev, m, obj, name),
        }
    }

    fn walk(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let mut stack = vec![self.top];
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if stack.len() > 1 {
                        stack.pop();
                    }
                }
                name => {
                    let cur = stack[stack.len() - 1];
                    let next = self.child(dev, cur, name)?.ok_or_else(|| {
                        Error::InvalidArgument(format!("zfs: no such file or directory: {path}"))
                    })?;
                    stack.push(next);
                }
            }
        }
        Ok(stack[stack.len() - 1])
    }

    fn synthetic(kind: EntryKind, mode: u16, size: u64, blocks: u64) -> FileAttrs {
        FileAttrs {
            kind,
            mode,
            uid: 0,
            gid: 0,
            size,
            blocks,
            nlink: if kind == EntryKind::Dir { 2 } else { 1 },
            atime: 0,
            mtime: 0,
            ctime: 0,
            rdev: 0,
            inode: 0,
        }
    }

    fn node_attrs(&mut self, dev: &mut dyn BlockDevice, node: Node) -> Result<FileAttrs> {
        match node {
            Node::VolDir(_) => Ok(Self::synthetic(EntryKind::Dir, 0o555, 0, 0)),
            Node::Obj(m, obj) => Ok(self.inode(dev, m, obj)?.attrs()),
            Node::Root(m) => match self.mounts.get(m).map(|x| &x.content) {
                Some(Content::Zpl { root, .. }) => {
                    let root = *root;
                    Ok(self.inode(dev, m, root)?.attrs())
                }
                Some(Content::Volume { size }) => {
                    let size = *size;
                    let used = match self.volume_dnode(dev, m) {
                        Ok(dn) => dn.used / 512,
                        Err(_) => 0,
                    };
                    Ok(Self::synthetic(EntryKind::Regular, 0o600, size, used))
                }
                _ => Ok(Self::synthetic(EntryKind::Dir, 0o555, 0, 0)),
            },
        }
    }

    /// The data object of volume `m`.
    fn volume_dnode(&mut self, dev: &mut dyn BlockDevice, m: usize) -> Result<Dnode> {
        let os = self
            .mounts
            .get(m)
            .and_then(|x| x.os.as_ref())
            .ok_or_else(|| bad("stale dataset"))?;
        self.pool.dnode(dev, os, 1)
    }

    /// Resolve `path` to its attributes.
    pub fn lookup(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Entry> {
        let node = self.walk(dev, path)?;
        Ok(Entry {
            attrs: self.node_attrs(dev, node)?,
        })
    }

    /// List the directory at `path`.
    pub fn list_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let node = self.walk(dev, path)?;
        let not_dir = || Error::InvalidArgument(format!("zfs: not a directory: {path}"));
        let (m, dir, graft) = match node {
            Node::VolDir(m) => {
                let attrs = self.node_attrs(dev, Node::Root(m))?;
                return Ok(vec![DirEntry {
                    name: volume_name(&self.mounts[m].name).to_string(),
                    inode: 0,
                    kind: EntryKind::Regular,
                    size: attrs.size,
                }]);
            }
            Node::Obj(m, obj) => (m, Some(obj), false),
            Node::Root(m) => match self.mounts.get(m).map(|x| &x.content) {
                Some(Content::Zpl { root, .. }) => (m, Some(*root), true),
                Some(Content::Volume { .. }) => return Err(not_dir()),
                _ => (m, None, true),
            },
        };
        let mut out = Vec::new();
        if let Some(dir) = dir {
            let ino = self.inode(dev, m, dir)?;
            if ino.kind() != EntryKind::Dir {
                return Err(not_dir());
            }
            let os = self.mounts[m]
                .os
                .as_ref()
                .ok_or_else(|| bad("stale dataset"))?;
            let entries = self.pool.zap_list(dev, os, &ino.dn)?;
            out.reserve(entries.len());
            for e in entries {
                let v = e.first();
                let obj = v & 0xffff_ffff_ffff;
                let mut kind = match v >> 60 {
                    1 => EntryKind::Fifo,
                    2 => EntryKind::Char,
                    DT_DIR => EntryKind::Dir,
                    6 => EntryKind::Block,
                    DT_REG => EntryKind::Regular,
                    10 => EntryKind::Symlink,
                    12 => EntryKind::Socket,
                    _ => EntryKind::Unknown,
                };
                let mut size = 0;
                if matches!(kind, EntryKind::Regular | EntryKind::Unknown) {
                    let ino = self.inode(dev, m, obj)?;
                    kind = ino.kind();
                    if kind == EntryKind::Regular {
                        size = ino.size;
                    }
                }
                out.push(DirEntry {
                    name: String::from_utf8_lossy(&e.name).into_owned(),
                    inode: obj as u32,
                    kind,
                    size,
                });
            }
        }
        if graft {
            let names: Vec<String> = self.mounts[m]
                .children
                .iter()
                .map(|(n, _)| n.clone())
                .collect();
            for name in names {
                // A dataset that cannot be opened still shows up; reading
                // into it reports why.
                let (kind, size) = match self.child_mount(dev, m, &name) {
                    Ok(Some(idx)) => match self.mounts[idx].content {
                        Content::Volume { size } => (EntryKind::Regular, size),
                        _ => (EntryKind::Dir, 0),
                    },
                    _ => (EntryKind::Dir, 0),
                };
                out.retain(|e| e.name != name);
                out.push(DirEntry {
                    name,
                    inode: 0,
                    kind,
                    size,
                });
            }
        }
        Ok(out)
    }

    /// Open the regular file (or volume) at `path` for reading.
    pub fn open_file_reader<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let not_file = || Error::InvalidArgument(format!("zfs: not a regular file: {path}"));
        let (m, dn, size) = match self.walk(dev, path)? {
            Node::VolDir(_) => return Err(not_file()),
            Node::Obj(m, obj) => {
                let ino = self.inode(dev, m, obj)?;
                if ino.kind() != EntryKind::Regular {
                    return Err(not_file());
                }
                (m, ino.dn, ino.size)
            }
            Node::Root(m) => match self.mounts.get(m).map(|x| &x.content) {
                Some(Content::Volume { size }) => {
                    let size = *size;
                    (m, self.volume_dnode(dev, m)?, size)
                }
                _ => return Err(not_file()),
            },
        };
        Ok(FileReader {
            fs: self,
            dev,
            m,
            dn,
            size,
            pos: 0,
        })
    }

    /// Target of the symbolic link at `path`.
    pub fn read_symlink(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let not_link = || Error::InvalidArgument(format!("zfs: not a symbolic link: {path}"));
        let Node::Obj(m, obj) = self.walk(dev, path)? else {
            return Err(not_link());
        };
        let ino = self.inode(dev, m, obj)?;
        if ino.kind() != EntryKind::Symlink {
            return Err(not_link());
        }
        let mut target = match ino.symlink {
            Some(t) => t,
            None => {
                if ino.size > MAX_SYMLINK {
                    return Err(bad("symbolic link too long"));
                }
                let mut buf = vec![0u8; ino.size as usize];
                let key = self.mounts[m].os.as_ref().and_then(|o| o.key.as_deref());
                self.pool.read_obj(dev, &ino.dn, key, 0, &mut buf)?;
                buf
            }
        };
        target.truncate(ino.size.min(target.len() as u64) as usize);
        if let Some(nul) = target.iter().position(|&b| b == 0) {
            target.truncate(nul);
        }
        String::from_utf8(target)
            .map_err(|_| Error::Unsupported("zfs: non-UTF-8 symbolic link".into()))
    }

    /// Extended attributes of `path`: those kept in the system attributes
    /// and those kept as files in the hidden xattr directory.
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let (m, obj) = match self.walk(dev, path)? {
            Node::Obj(m, obj) => (m, obj),
            Node::Root(m) => match self.zpl_root(m) {
                Some(root) => (m, root),
                None => return Ok(Vec::new()),
            },
            Node::VolDir(_) => return Ok(Vec::new()),
        };
        let ino = self.inode(dev, m, obj)?;
        let mut out = Vec::new();
        if let Some(packed) = &ino.dxattr {
            for (name, value) in nvlist::parse(packed)?.0 {
                if let Nv::Bytes(value) = value {
                    out.push(XattrPair { name, value });
                }
            }
        }
        if ino.xattr_dir != 0 {
            let dir = self.inode(dev, m, ino.xattr_dir)?;
            let os = self.mounts[m]
                .os
                .as_ref()
                .ok_or_else(|| bad("stale dataset"))?;
            let entries = self.pool.zap_list(dev, os, &dir.dn)?;
            let mut total = 0u64;
            for e in entries {
                let file = self.inode(dev, m, e.first() & 0xffff_ffff_ffff)?;
                total = total.saturating_add(file.size);
                if total > MAX_XATTR_BYTES {
                    return Err(Error::Unsupported(
                        "zfs: extended attributes larger than 64 MiB".into(),
                    ));
                }
                let mut value = vec![0u8; file.size as usize];
                let key = self.mounts[m].os.as_ref().and_then(|o| o.key.as_deref());
                self.pool.read_obj(dev, &file.dn, key, 0, &mut value)?;
                let name = String::from_utf8_lossy(&e.name).into_owned();
                if !out.iter().any(|x: &XattrPair| x.name == name) {
                    out.push(XattrPair { name, value });
                }
            }
        }
        Ok(out)
    }

    fn stats(&self) -> StatFs {
        let blocks = self.capacity / 512;
        let free = self.capacity.saturating_sub(self.used) / 512;
        let objects = match self.top {
            Node::Root(m) | Node::Obj(m, _) | Node::VolDir(m) => self
                .mounts
                .get(m)
                .and_then(|x| x.os.as_ref())
                .map_or(0, |o| o.objects),
        };
        StatFs {
            block_size: 512,
            blocks,
            blocks_free: free,
            blocks_avail: free,
            inodes: objects.saturating_add(free),
            inodes_free: free,
            name_max: 255,
        }
    }
}

/// Name a volume gets when it is the top dataset: its last path component.
fn volume_name(dataset: &str) -> &str {
    let base = dataset.rsplit('/').next().unwrap_or(dataset);
    base.split('@').next().unwrap_or(base)
}

/// Seekable reader over one file or volume.
pub struct FileReader<'a> {
    fs: &'a mut Zfs,
    dev: &'a mut dyn BlockDevice,
    m: usize,
    dn: Dnode,
    size: u64,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.size
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.size.saturating_sub(self.pos).min(buf.len() as u64) as usize;
        if n > 0 {
            let key = self
                .fs
                .mounts
                .get(self.m)
                .and_then(|x| x.os.as_ref())
                .and_then(|o| o.key.as_deref());
            self.fs
                .pool
                .read_obj(self.dev, &self.dn, key, self.pos, &mut buf[..n])
                .map_err(io::Error::other)?;
            self.pos += n as u64;
        }
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.size) + i128::from(x),
        };
        self.pos = u64::try_from(new)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zfs: invalid file offset"))?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_numbers_by_writer() {
        // Linux: MKDEV(7, 300).
        assert_eq!(split_rdev((7 << 20) | 300), (7, 300));
        // FreeBSD: major 5, minor 1.
        assert_eq!(split_rdev(0x501), (5, 1));
        // illumos: major in the high word.
        assert_eq!(split_rdev((33 << 32) | 7), (33, 7));
    }

    #[test]
    fn parsers_survive_noise() {
        let mut x = 0x1234_5678u32;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    (x >> 16) as u8
                })
                .collect()
        };
        let sa = Sa::default();
        for round in 0..2000usize {
            let mut buf = noise(64 + round % 1500);
            if round % 2 == 0 && buf.len() > 8 {
                buf[..4].copy_from_slice(&[1, 1, 0, 0]);
            }
            let _ = nvlist::parse(&buf);
            for en in [En::Le, En::Be] {
                let _ = Dnode::parse(&buf, en);
                let _ = Bp::parse(&buf, en).map(|bp| (bp.lsize(), bp.fill(), bp.is_hole()));
                let _ = sa.parse(&buf, en, &mut Vec::new());
            }
            for kind in 0..20u8 {
                let _ = compress::decompress(kind, &buf, 4096);
                let _ = cksum::compute(kind, &buf, En::Le, Some(&[7; 32]));
            }
        }
    }
}
