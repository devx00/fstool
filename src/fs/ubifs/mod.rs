//! Read UBIFS, the Linux flash file system that lives in a UBI volume.
//!
//! The reader accepts a UBI volume (see [`crate::block::ubi`]), a bare
//! image as `mkfs.ubifs` writes it (the logical eraseblocks back to back,
//! cut after the last one written), and, for convenience, a whole UBI
//! image, of which it takes the first volume that holds a UBIFS
//! ([`Options::ubi_volume`] names another).
//!
//! ```text
//! LEB 0      superblock node
//! LEB 1, 2   master node (two copies; the newest valid node counts)
//! LEB 3..    log | LPT (space accounting, not read) | orphans | main area
//! ```
//!
//! Everything is a node with a common header (magic, CRC, sequence
//! number, length, type). The main area holds the index, a B+tree keyed
//! by `(inode number, key type, name hash or block number)` whose leaves
//! point at inode, data, directory-entry and xattr-entry nodes, and the
//! journal: nodes written after the last commit, found through the log
//! and replayed on open. What is read:
//!
//! - format versions 4 and 5 (and 3), key hashes R5 and "test", with
//!   colliding names resolved by comparing the stored names;
//! - the superblock flags: big LPT and space fixup (neither changes what
//!   a reader sees), double hash, encryption, authentication;
//! - data nodes compressed per node with LZO, zlib (raw deflate) or zstd,
//!   or stored; holes; files of any size; symlinks, devices, FIFOs,
//!   sockets, hard links; extended attributes;
//! - journal replay (log, buds, deletions, truncations, the size fix-up
//!   after an unclean unmount) and the orphan area;
//! - fscrypt: contexts in the `c` xattr, data nodes compressed, padded
//!   and then encrypted per block, encrypted names and symlinks. Without
//!   the master key ([`Options::master_keys`], [`Ubifs::add_master_key`])
//!   directories list under the kernel's no-key names, which also
//!   resolve, and metadata stays readable;
//! - authentication: the index is a hash tree rooted in the master node.
//!   With [`Options::auth_key`] every hash on the way to a node is
//!   checked, together with the HMACs of superblock, master node and
//!   journal (or, for an image signed by `mkfs.ubifs` and never mounted,
//!   the superblock's hash of the master node). Without the key the file
//!   system reads the same, unchecked. The PKCS#7 signature of an
//!   offline-signed image is not verified.
//!
//! References: the kernel's `fs/ubifs/ubifs-media.h` and
//! `Documentation/filesystems/ubifs.rst`, `ubifs-authentication.rst`,
//! and the UBIFS white paper.

mod auth;
mod index;
mod node;

use crate::block::BlockDevice;
use crate::block::ubi;
use crate::compression::{self, Algo};
use crate::fs::fscrypt;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, StatFs, XattrPair};
use crate::{Error, Result};
use index::{Index, Leaf, Tree, Vol};
use node::{Dent, Inode, Master, Superblock};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Ubifs, "ubifs", xattrs);

/// Name of the xattr that holds an inode's fscrypt context.
const XATTR_ENCRYPTION_CONTEXT: &[u8] = b"c";
/// Name limit of the file system.
const NAME_MAX: u32 = 255;

const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
const S_IFCHR: u32 = 0o020000;
const S_IFIFO: u32 = 0o010000;

fn invalid(reason: impl AsRef<str>) -> Error {
    Error::InvalidImage(format!("ubifs: {}", reason.as_ref()))
}

/// An fscrypt master key.
#[derive(Clone)]
pub struct MasterKey {
    /// The raw key, 16 to 64 bytes.
    pub raw: Vec<u8>,
    /// For v1 policies (what `mkfs.ubifs` writes): the 8-byte descriptor
    /// the policies name the key by. `None` for v2 policies, which use an
    /// identifier derived from the key itself.
    pub descriptor: Option<[u8; 8]>,
}

/// What [`Ubifs::open_with`] needs that the image cannot supply.
#[derive(Default, Clone)]
pub struct Options {
    /// fscrypt master keys.
    pub master_keys: Vec<MasterKey>,
    /// The HMAC key of an authenticated file system. When set, hashes
    /// and HMACs are verified and a mismatch is an error.
    pub auth_key: Option<Vec<u8>>,
    /// When the device is a whole UBI image: the name of the volume to
    /// open. `None` takes the first volume that holds a UBIFS.
    pub ubi_volume: Option<String>,
}

/// How an encryption policy names its master key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyKey {
    /// v1 `master_key_descriptor`.
    Descriptor([u8; 8]),
    /// v2 `master_key_identifier`.
    Identifier([u8; 16]),
}

/// The fscrypt policy of an encrypted inode ([`Ubifs::encryption_policy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptionPolicy {
    /// Policy version, 1 or 2.
    pub version: u8,
    /// `FSCRYPT_MODE_*` of file contents (1 AES-256-XTS, 5 AES-128-CBC).
    pub contents_mode: u8,
    /// `FSCRYPT_MODE_*` of file names (4 AES-256-CTS, 6 AES-128-CTS).
    pub filenames_mode: u8,
    /// `FSCRYPT_POLICY_FLAGS_*`; the low two bits select the name padding.
    pub flags: u8,
    /// The master key the policy names.
    pub master_key: PolicyKey,
    /// Whether that key has been supplied.
    pub unlocked: bool,
}

/// Hash algorithm of an authenticated file system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

/// Authentication state of an opened file system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authentication {
    /// The file system is not authenticated.
    None,
    /// Authenticated, opened without the key: nothing is verified.
    Unverified(HashAlgorithm),
    /// Authenticated and opened with the key: every node read is checked
    /// against the hash tree, whose root the key vouches for.
    Verified(HashAlgorithm),
    /// Signed by `mkfs.ubifs` and never mounted, opened with a key: the
    /// hash tree is checked down from the superblock, but no HMAC exists
    /// yet that the key could vouch for.
    OfflineSigned(HashAlgorithm),
}

/// Facts from the superblock and master node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub uuid: [u8; 16],
    /// On-flash format version (4, or 5 with encryption or double hash).
    pub fmt_version: u32,
    pub ro_compat_version: u32,
    pub min_io_size: u32,
    pub leb_size: u32,
    pub leb_cnt: u32,
    pub max_leb_cnt: u32,
    pub log_lebs: u32,
    pub lpt_lebs: u32,
    pub orph_lebs: u32,
    pub jhead_cnt: u32,
    pub fanout: u32,
    pub max_bud_bytes: u64,
    pub time_gran: u32,
    /// Key hash: `"r5"` or `"test"`.
    pub key_hash: &'static str,
    /// Compressor new files get: `"none"`, `"lzo"`, `"zlib"`, `"zstd"`.
    pub default_compr: &'static str,
    pub big_lpt: bool,
    pub space_fixup: bool,
    pub double_hash: bool,
    pub encryption: bool,
    pub authentication: Authentication,
    /// Commit number of the master node in use.
    pub commit: u64,
    pub highest_inum: u64,
    /// The file system was not unmounted cleanly.
    pub unclean: bool,
    /// Journal eraseblocks and nodes replayed on open.
    pub journal_buds: u32,
    pub journal_nodes: u64,
}

/// Encryption state of one inode.
enum Crypt {
    Plain,
    /// Encrypted, master key absent.
    Locked(fscrypt::Context),
    Unlocked(Box<fscrypt::FileKey>),
}

fn locked_error(what: &str, ctx: &fscrypt::Context) -> Error {
    let (kind, how) = match ctx.key {
        fscrypt::KeyRef::Descriptor(_) => ("descriptor", "Ubifs::add_master_key_with_descriptor"),
        fscrypt::KeyRef::Identifier(_) => ("identifier", "Ubifs::add_master_key"),
    };
    Error::Unsupported(format!(
        "ubifs: {what} is encrypted (fscrypt v{} policy, master key {kind} {}) and that key \
         was not supplied; add it with {how}",
        ctx.version,
        ctx.key.hex()
    ))
}

/// Where the eraseblocks of the file system are.
struct Io {
    /// Set when the device is a whole UBI image: its mapping and the
    /// index of the volume.
    ubi: Option<(ubi::Layout, usize)>,
    /// Bytes the device (or volume) holds; what lies past them was
    /// never written.
    size: u64,
}

impl Io {
    fn detect(dev: &mut dyn BlockDevice, opts: &Options) -> Result<Self> {
        let size = dev.total_size();
        let mut magic = [0u8; 4];
        if size >= 4 {
            dev.read_at(0, &mut magic)?;
        }
        if u32::from_le_bytes(magic) == node::NODE_MAGIC {
            return Ok(Self { ubi: None, size });
        }
        if !ubi::probe(dev)? {
            return Err(invalid("no superblock node"));
        }
        let layout = ubi::Layout::attach(dev, &ubi::Options::default())?;
        let mut chosen = None;
        for (i, vol) in layout.volumes().iter().enumerate() {
            let hit = match &opts.ubi_volume {
                Some(name) => vol.name == *name,
                None => {
                    vol.size >= 4
                        && layout.read_volume(dev, i, 0, &mut magic).is_ok()
                        && u32::from_le_bytes(magic) == node::NODE_MAGIC
                }
            };
            if hit {
                chosen = Some((i, vol.size));
                break;
            }
        }
        let (i, size) = chosen.ok_or_else(|| match &opts.ubi_volume {
            Some(name) => Error::InvalidArgument(format!("ubifs: no UBI volume named {name:?}")),
            None => invalid("the UBI image holds no UBIFS volume"),
        })?;
        Ok(Self {
            ubi: Some((layout, i)),
            size,
        })
    }

    /// Read at a byte offset of the volume; past its end reads as erased
    /// flash.
    fn read(&self, dev: &mut dyn BlockDevice, off: u64, buf: &mut [u8]) -> Result<()> {
        let have = self.size.saturating_sub(off).min(buf.len() as u64) as usize;
        let (data, pad) = buf.split_at_mut(have);
        if !data.is_empty() {
            match &self.ubi {
                Some((layout, i)) => layout.read_volume(dev, *i, off, data)?,
                None => dev.read_at(off, data)?,
            }
        }
        pad.fill(0xff);
        Ok(())
    }
}

/// Whether the device starts with a UBIFS superblock node (a UBI volume
/// or a bare `mkfs.ubifs` image).
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < node::SB_NODE_SZ as u64 {
        return Ok(false);
    }
    let mut ch = [0u8; node::CH_SZ];
    dev.read_at(0, &mut ch)?;
    Ok(node::le32(&ch, 0) == node::NODE_MAGIC
        && ch[20] == node::NODE_SB
        && node::le32(&ch, 16) as usize == node::SB_NODE_SZ)
}

/// Open a UBIFS; see [`Ubifs::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Ubifs> {
    Ubifs::open(dev)
}

/// A file or directory found by path.
struct Entry {
    attrs: FileAttrs,
    ino: Inode,
}

/// An opened UBIFS.
pub struct Ubifs {
    vol: Vol,
    mst: Master,
    tree: Tree,
    keys: fscrypt::MasterKeys,
    orphans: Vec<u64>,
    ubi_volume: Option<ubi::VolumeInfo>,
}

/// The newest valid master node of the two master eraseblocks, with its
/// raw bytes.
fn find_master(vol: &Vol, dev: &mut dyn BlockDevice) -> Result<(Master, Vec<u8>)> {
    let mut best: Option<(Master, Vec<u8>)> = None;
    for lnum in [node::MST_LNUM, node::MST_LNUM + 1] {
        let buf = vol.leb_tail(dev, lnum, 0)?;
        let mut at = 0;
        while let Some(rest) = buf.get(at..).filter(|r| r.len() >= node::MST_NODE_SZ) {
            at += node::ALIGN;
            if node::le32(rest, 0) != node::NODE_MAGIC {
                continue;
            }
            let Some(ch) = node::check_node(rest) else {
                continue;
            };
            if ch.node_type != node::NODE_MST || ch.len as usize != node::MST_NODE_SZ {
                continue;
            }
            let Some(mst) = Master::parse(rest, ch) else {
                continue;
            };
            if best.as_ref().is_none_or(|(b, _)| b.sqnum < mst.sqnum) {
                best = Some((mst, rest[..node::MST_NODE_SZ].to_vec()));
            }
        }
    }
    best.ok_or_else(|| invalid("no valid master node"))
}

fn compressor_name(id: u16) -> &'static str {
    match id {
        node::COMPR_NONE => "none",
        node::COMPR_LZO => "lzo",
        node::COMPR_ZLIB => "zlib",
        node::COMPR_ZSTD => "zstd",
        _ => "unknown",
    }
}

/// Inflate a raw deflate stream (what UBIFS calls zlib) of at most
/// `size` bytes.
#[cfg(feature = "gzip")]
fn inflate_raw(src: &[u8], size: usize) -> Result<Vec<u8>> {
    use compcol::{Algorithm, Decoder, Status};
    let bad = |e| invalid(format!("zlib data node does not inflate: {e}"));
    let mut dec = compcol::deflate::Deflate::decoder();
    // One byte more than expected, to notice a stream that is too long.
    let mut out = vec![0u8; size + 1];
    let (mut consumed, mut written) = (0, 0);
    loop {
        let (p, status) = dec
            .decode(&src[consumed..], &mut out[written..])
            .map_err(bad)?;
        consumed += p.consumed;
        written += p.written;
        match status {
            Status::StreamEnd => break,
            Status::InputEmpty => {
                loop {
                    let (p, status) = dec.finish(&mut out[written..]).map_err(bad)?;
                    written += p.written;
                    if matches!(status, Status::StreamEnd) || p.written == 0 {
                        break;
                    }
                }
                break;
            }
            Status::OutputFull if written >= out.len() => break,
            Status::OutputFull if p.written == 0 && p.consumed == 0 => break,
            Status::OutputFull => {}
        }
    }
    out.truncate(written);
    Ok(out)
}

#[cfg(not(feature = "gzip"))]
fn inflate_raw(_: &[u8], _: usize) -> Result<Vec<u8>> {
    Err(Error::Unsupported(
        "ubifs: zlib-compressed data nodes need the `gzip` feature".into(),
    ))
}

/// Decompress the payload of a data node into exactly `size` bytes.
fn decompress(compr: u16, data: &[u8], size: usize) -> Result<Vec<u8>> {
    let out = match compr {
        node::COMPR_NONE => data.to_vec(),
        node::COMPR_LZO => compression::decompress(Algo::Lzo, data, size)?,
        node::COMPR_ZLIB => inflate_raw(data, size)?,
        node::COMPR_ZSTD => compression::decompress(Algo::Zstd, data, size)?,
        other => {
            return Err(Error::Unsupported(format!(
                "ubifs: data node compression type {other}"
            )));
        }
    };
    if out.len() != size {
        return Err(invalid(format!(
            "data node holds {} bytes, its header says {size}",
            out.len()
        )));
    }
    Ok(out)
}

fn lossy(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

fn clamp_time(secs: u64) -> u32 {
    u32::try_from(secs).unwrap_or(u32::MAX)
}

impl Ubifs {
    /// Open a UBIFS from a UBI volume, a bare `mkfs.ubifs` image or a
    /// whole UBI image, replaying its journal.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open with keys or a volume choice; see [`Options`].
    pub fn open_with(dev: &mut dyn BlockDevice, opts: Options) -> Result<Self> {
        let io = Io::detect(dev, &opts)?;
        let ubi_volume = io
            .ubi
            .as_ref()
            .and_then(|(layout, i)| layout.volumes().get(*i).cloned());
        let mut sb_node = vec![0u8; node::SB_NODE_SZ];
        io.read(dev, 0, &mut sb_node)?;
        match node::check_node(&sb_node) {
            Some(ch) if ch.node_type == node::NODE_SB && ch.len as usize == node::SB_NODE_SZ => {}
            _ => return Err(invalid("no valid superblock node")),
        }
        let sb = Superblock::parse(&sb_node)?;
        let auth = if sb.flags & node::FLG_AUTHENTICATION != 0 {
            Some(auth::Auth {
                algo: auth::Algo::from_disk(sb.hash_algo)?,
                key: opts.auth_key.clone(),
                offline_signed: sb.hmac_wkm.iter().all(|&b| b == 0),
            })
        } else if opts.auth_key.is_some() {
            return Err(Error::InvalidArgument(
                "ubifs: an authentication key was supplied, but the file system is not \
                 authenticated"
                    .into(),
            ));
        } else {
            None
        };
        let hash_len = auth.as_ref().map_or(0, |a| a.algo.len());
        let idx_max =
            node::IDX_NODE_SZ as u64 + u64::from(sb.fanout) * (node::BRANCH_SZ + hash_len) as u64;
        if idx_max > u64::from(sb.leb_size) {
            return Err(invalid("index nodes do not fit an eraseblock"));
        }
        let max_node = idx_max
            .max((node::INO_NODE_SZ + node::MAX_INO_DATA) as u64)
            .min(u64::from(sb.leb_size)) as u32;
        let main_first = sb
            .main_first()
            .ok_or_else(|| invalid("bad superblock geometry"))?;
        let vol = Vol {
            io,
            sb,
            auth,
            main_first,
            max_node,
        };
        let (mst, mst_node) = find_master(&vol, dev)?;
        if let Some(auth) = &vol.auth {
            auth.check_roots(&sb_node, &mst_node)?;
        }
        let index = Index::new(&vol, &mst);
        let unclean = mst.flags & node::MST_DIRTY != 0;
        let overlay = index::replay(&vol, dev, &mst, unclean)?;
        let mut me = Self {
            vol,
            mst,
            tree: Tree { index, overlay },
            keys: fscrypt::MasterKeys::new(),
            orphans: Vec::new(),
            ubi_volume,
        };
        // The root must be reachable; this also checks the root index
        // node (and its hash, with a key).
        let root = me.inode(dev, node::ROOT_INO)?;
        if root.mode & S_IFMT != S_IFDIR {
            return Err(invalid("the root inode is not a directory"));
        }
        if me.mst.flags & node::MST_NO_ORPHS == 0 {
            me.kill_orphans(dev)?;
        }
        for k in &opts.master_keys {
            match k.descriptor {
                Some(d) => me.add_master_key_with_descriptor(d, &k.raw)?,
                None => {
                    me.add_master_key(&k.raw)?;
                }
            }
        }
        Ok(me)
    }

    /// Drop the inodes the orphan area lists that are indeed unlinked,
    /// as the kernel does on the first mount after an unclean unmount.
    fn kill_orphans(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        for inum in index::read_orphans(&self.vol, dev)? {
            let Ok(inum32) = u32::try_from(inum) else {
                continue;
            };
            if self.inode(dev, inum32).is_ok_and(|ino| ino.nlink == 0) {
                let (lo, hi) = node::inode_span(inum32);
                self.tree.overlay.remove_range(lo, hi);
                self.orphans.push(inum);
            }
        }
        self.tree.overlay.finish();
        Ok(())
    }

    /// Supply a raw fscrypt master key (16..=64 bytes) for v2 policies.
    /// Returns the key identifier those policies carry.
    pub fn add_master_key(&mut self, raw: &[u8]) -> Result<[u8; 16]> {
        self.keys.add(raw)
    }

    /// Supply a raw fscrypt master key for v1 policies, under the 8-byte
    /// descriptor they name it by (see [`Self::encryption_policy`]).
    pub fn add_master_key_with_descriptor(
        &mut self,
        descriptor: [u8; 8],
        raw: &[u8],
    ) -> Result<()> {
        self.keys.add_with_descriptor(descriptor, raw)
    }

    /// Facts from the superblock and master node.
    pub fn info(&self) -> Info {
        let sb = &self.vol.sb;
        let algo = |a: auth::Algo| match a {
            auth::Algo::Sha1 => HashAlgorithm::Sha1,
            auth::Algo::Sha224 => HashAlgorithm::Sha224,
            auth::Algo::Sha256 => HashAlgorithm::Sha256,
            auth::Algo::Sha384 => HashAlgorithm::Sha384,
            auth::Algo::Sha512 => HashAlgorithm::Sha512,
        };
        Info {
            uuid: sb.uuid,
            fmt_version: sb.fmt_version,
            ro_compat_version: sb.ro_compat_version,
            min_io_size: sb.min_io_size,
            leb_size: sb.leb_size,
            leb_cnt: sb.leb_cnt,
            max_leb_cnt: sb.max_leb_cnt,
            log_lebs: sb.log_lebs,
            lpt_lebs: sb.lpt_lebs,
            orph_lebs: sb.orph_lebs,
            jhead_cnt: sb.jhead_cnt,
            fanout: sb.fanout,
            max_bud_bytes: sb.max_bud_bytes,
            time_gran: sb.time_gran,
            key_hash: if sb.key_hash == 0 { "r5" } else { "test" },
            default_compr: compressor_name(sb.default_compr),
            big_lpt: sb.flags & node::FLG_BIGLPT != 0,
            space_fixup: sb.flags & node::FLG_SPACE_FIXUP != 0,
            double_hash: sb.flags & node::FLG_DOUBLE_HASH != 0,
            encryption: sb.flags & node::FLG_ENCRYPTION != 0,
            authentication: match &self.vol.auth {
                None => Authentication::None,
                Some(a) if !a.verifying() => Authentication::Unverified(algo(a.algo)),
                Some(a) if a.offline_signed => Authentication::OfflineSigned(algo(a.algo)),
                Some(a) => Authentication::Verified(algo(a.algo)),
            },
            commit: self.mst.cmt_no,
            highest_inum: self.mst.highest_inum,
            unclean: self.mst.flags & node::MST_DIRTY != 0,
            journal_buds: self.tree.overlay.buds,
            journal_nodes: self.tree.overlay.nodes,
        }
    }

    /// Name of the authentication hash, for messages.
    pub fn hash_algorithm_name(&self) -> Option<&'static str> {
        self.vol.auth.as_ref().map(|a| a.algo.name())
    }

    /// The UBI volume the file system was found in, when the device
    /// passed to `open` was a whole UBI image.
    pub fn ubi_volume(&self) -> Option<&ubi::VolumeInfo> {
        self.ubi_volume.as_ref()
    }

    /// Inodes that were unlinked while open when the file system went
    /// down, and that the next mount would delete. They are not
    /// reachable by path.
    pub fn orphans(&self) -> &[u64] {
        &self.orphans
    }

    fn stats(&self) -> StatFs {
        let sb = &self.vol.sb;
        let block = node::BLOCK_SIZE as u64;
        let main = u64::from(sb.leb_cnt.saturating_sub(self.vol.main_first));
        let blocks = main * u64::from(sb.leb_size) / block;
        // Free plus reclaimable space, before the index's share: an upper
        // bound of what the kernel's budgeting would report.
        let free = (self.mst.total_free.saturating_add(self.mst.total_dirty) / block).min(blocks);
        StatFs {
            block_size: node::BLOCK_SIZE as u32,
            blocks,
            blocks_free: free,
            blocks_avail: free.saturating_sub(sb.rp_size / block),
            inodes: 0,
            inodes_free: 0,
            name_max: NAME_MAX,
        }
    }

    /// Load inode `inum`.
    fn inode(&self, dev: &mut dyn BlockDevice, inum: u32) -> Result<Inode> {
        let key = node::key(inum, node::KEY_INO, 0);
        let leaf = self
            .tree
            .get(&self.vol, dev, key)?
            .ok_or_else(|| invalid(format!("inode {inum} is missing")))?;
        let raw = self.vol.read_leaf(dev, &leaf, node::NODE_INO)?;
        if raw.len() < node::INO_NODE_SZ {
            return Err(invalid(format!("inode {inum} has a short node")));
        }
        let mut ino = Inode::parse(&raw)?;
        // After an unclean unmount data may have reached the flash
        // before the inode that accounts for it.
        if ino.mode & S_IFMT == S_IFREG
            && let Some(size) = self.tree.overlay.data_size(inum)
        {
            ino.size = ino.size.max(size);
        }
        Ok(ino)
    }

    fn inode_of(&self, dev: &mut dyn BlockDevice, dent: &Dent) -> Result<Inode> {
        let inum = u32::try_from(dent.inum)
            .map_err(|_| invalid("entry points at an inode number beyond 32 bits"))?;
        self.inode(dev, inum)
    }

    fn attrs(ino: &Inode) -> FileAttrs {
        let kind = match ino.mode & S_IFMT {
            S_IFREG => EntryKind::Regular,
            S_IFDIR => EntryKind::Dir,
            S_IFLNK => EntryKind::Symlink,
            S_IFBLK => EntryKind::Block,
            S_IFCHR => EntryKind::Char,
            S_IFIFO => EntryKind::Fifo,
            S_IFSOCK => EntryKind::Socket,
            _ => EntryKind::Unknown,
        };
        let size = match kind {
            EntryKind::Regular | EntryKind::Dir | EntryKind::Symlink => ino.size,
            _ => 0,
        };
        FileAttrs {
            kind,
            mode: (ino.mode & 0o7777) as u16,
            uid: ino.uid,
            gid: ino.gid,
            size,
            // As the kernel reports: data and xattrs, in whole blocks.
            blocks: if kind == EntryKind::Regular {
                size.saturating_add(u64::from(ino.xattr_size))
                    .div_ceil(node::BLOCK_SIZE as u64)
                    .saturating_mul(node::BLOCK_SIZE as u64 / 512)
            } else {
                0
            },
            nlink: ino.nlink,
            atime: clamp_time(ino.atime),
            mtime: clamp_time(ino.mtime),
            ctime: clamp_time(ino.ctime),
            rdev: if matches!(kind, EntryKind::Block | EntryKind::Char) {
                // Stored in the kernel's `new_encode_dev` layout, in 4
                // bytes or, for large numbers, 8.
                node::le32(&ino.data, 0)
            } else {
                0
            },
            inode: ino.inum,
        }
    }

    /// The value of xattr `name` of inode `host`.
    fn xattr_value(
        &self,
        dev: &mut dyn BlockDevice,
        host: u32,
        name: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let key = node::key(
            host,
            node::KEY_XENT,
            node::name_hash(self.vol.sb.key_hash, name),
        );
        for dent in self
            .tree
            .entries(&self.vol, dev, key, key, node::NODE_XENT)?
        {
            if dent.name == name {
                return Ok(Some(self.inode_of(dev, &dent)?.data));
            }
        }
        Ok(None)
    }

    fn context(&self, dev: &mut dyn BlockDevice, ino: &Inode) -> Result<Option<fscrypt::Context>> {
        if ino.flags & node::INO_CRYPT_FL == 0 {
            return Ok(None);
        }
        let raw = self
            .xattr_value(dev, ino.inum, XATTR_ENCRYPTION_CONTEXT)?
            .ok_or_else(|| {
                invalid(format!(
                    "encrypted inode {} has no encryption context",
                    ino.inum
                ))
            })?;
        fscrypt::Context::parse(&raw).map(Some)
    }

    fn crypt(&self, dev: &mut dyn BlockDevice, ino: &Inode) -> Result<Crypt> {
        let Some(ctx) = self.context(dev, ino)? else {
            return Ok(Crypt::Plain);
        };
        Ok(
            match self
                .keys
                .unlock(&ctx, u64::from(ino.inum), &self.vol.sb.uuid)?
            {
                Some(key) => Crypt::Unlocked(Box::new(key)),
                None => Crypt::Locked(ctx),
            },
        )
    }

    /// The entries of directory `dir` with the names a listing shows:
    /// decrypted when the key is there, the kernel's no-key names
    /// otherwise.
    fn dir_entries(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        crypt: &Crypt,
    ) -> Result<Vec<(String, Dent)>> {
        let (lo, hi) = node::type_span(dir.inum, node::KEY_DENT);
        let dents = self.tree.entries(&self.vol, dev, lo, hi, node::NODE_DENT)?;
        Ok(dents
            .into_iter()
            .map(|d| {
                let nokey =
                    || fscrypt::nokey_name_encode(node::key_value(d.key), d.cookie, &d.name);
                let name = match crypt {
                    Crypt::Plain => lossy(&d.name),
                    Crypt::Unlocked(key) => match key.decrypt_name(&d.name) {
                        Ok(plain) => lossy(&plain),
                        Err(_) => nokey(),
                    },
                    Crypt::Locked(_) => nokey(),
                };
                (name, d)
            })
            .collect())
    }

    /// Find `name` in directory `dir`.
    fn child(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        crypt: &Crypt,
        name: &str,
    ) -> Result<Option<Dent>> {
        let sb = &self.vol.sb;
        let by_hash = |dev: &mut dyn BlockDevice, hash: u32| {
            let key = node::key(dir.inum, node::KEY_DENT, hash);
            self.tree.entries(&self.vol, dev, key, key, node::NODE_DENT)
        };
        let found = match crypt {
            Crypt::Plain => by_hash(dev, node::name_hash(sb.key_hash, name.as_bytes()))?
                .into_iter()
                .find(|d| d.name == name.as_bytes()),
            // The key hash of an encrypted name is that of its ciphertext.
            Crypt::Unlocked(key) => match key.encrypt_name(name.as_bytes()) {
                Ok(stored) => by_hash(dev, node::name_hash(sb.key_hash, &stored))?
                    .into_iter()
                    .find(|d| d.name == stored),
                Err(_) => None,
            },
            // A no-key name carries the key hash and, with double hash,
            // the entry's cookie.
            Crypt::Locked(_) => match fscrypt::nokey_name_decode(name) {
                Some(nokey) => by_hash(dev, nokey.hash & node::KEY_VALUE_MASK)?
                    .into_iter()
                    .find(|d| {
                        nokey.matches(&d.name)
                            && (sb.flags & node::FLG_DOUBLE_HASH == 0
                                || d.cookie == nokey.minor_hash)
                    }),
                None => None,
            },
        };
        if found.is_some() || !name.contains(char::REPLACEMENT_CHARACTER) {
            return Ok(found);
        }
        // A name that is not UTF-8 is listed lossily; find it the way it
        // was listed.
        Ok(self
            .dir_entries(dev, dir, crypt)?
            .into_iter()
            .find(|(shown, _)| shown == name)
            .map(|(_, d)| d))
    }

    /// Resolve a path. Symbolic links are not followed.
    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Entry> {
        let mut ino = self.inode(dev, node::ROOT_INO)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if ino.mode & S_IFMT != S_IFDIR {
                return Err(Error::InvalidArgument(format!(
                    "ubifs: {path:?} passes through a non-directory"
                )));
            }
            let crypt = self.crypt(dev, &ino)?;
            let dent = self
                .child(dev, &ino, &crypt, part)?
                .ok_or_else(|| Error::InvalidArgument(format!("ubifs: missing {path:?}")))?;
            ino = self.inode_of(dev, &dent)?;
        }
        Ok(Entry {
            attrs: Self::attrs(&ino),
            ino,
        })
    }

    /// List children. In an encrypted directory whose key is absent the
    /// names are the kernel's no-key names, which [`Self::list_path`]
    /// and every other path-taking method resolve.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("ubifs: not a directory".into()));
        }
        let crypt = self.crypt(dev, &dir.ino)?;
        let mut entries = Vec::new();
        for (name, dent) in self.dir_entries(dev, &dir.ino, &crypt)? {
            let kind = match dent.itype {
                0 => EntryKind::Regular,
                1 => EntryKind::Dir,
                2 => EntryKind::Symlink,
                3 => EntryKind::Block,
                4 => EntryKind::Char,
                5 => EntryKind::Fifo,
                6 => EntryKind::Socket,
                _ => EntryKind::Unknown,
            };
            let size = if kind == EntryKind::Regular {
                // A damaged inode does not hide the rest of the directory.
                self.inode_of(dev, &dent).map_or(0, |i| i.size)
            } else {
                0
            };
            entries.push(DirEntry {
                name,
                inode: dent.inum as u32,
                kind,
                size,
            });
        }
        Ok(entries)
    }

    /// Open a streaming, seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &'a self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let entry = self.lookup(dev, path)?;
        if entry.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "ubifs: expected a regular file".into(),
            ));
        }
        let key = match self.crypt(dev, &entry.ino)? {
            Crypt::Plain => None,
            Crypt::Unlocked(key) => Some(key),
            Crypt::Locked(ctx) => return Err(locked_error("the file", &ctx)),
        };
        Ok(FileReader {
            fs: self,
            dev,
            inum: entry.ino.inum,
            len: entry.ino.size,
            pos: 0,
            key,
            block: vec![0u8; node::BLOCK_SIZE],
            cached: None,
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let entry = self.lookup(dev, path)?;
        if entry.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "ubifs: expected a symbolic link".into(),
            ));
        }
        let target = match self.crypt(dev, &entry.ino)? {
            Crypt::Plain => entry.ino.data,
            Crypt::Unlocked(key) => key.decrypt_symlink(&entry.ino.data)?,
            Crypt::Locked(ctx) => return Err(locked_error("the link target", &ctx)),
        };
        let end = target.iter().position(|&b| b == 0).unwrap_or(target.len());
        Ok(lossy(&target[..end]))
    }

    /// Extended attributes of a path, values included. The fscrypt
    /// context is not listed; see [`Self::encryption_policy`].
    pub fn xattrs(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let entry = self.lookup(dev, path)?;
        let encrypted = entry.ino.flags & node::INO_CRYPT_FL != 0;
        let (lo, hi) = node::type_span(entry.ino.inum, node::KEY_XENT);
        let mut out = Vec::new();
        for dent in self.tree.entries(&self.vol, dev, lo, hi, node::NODE_XENT)? {
            if encrypted && dent.name == XATTR_ENCRYPTION_CONTEXT {
                continue;
            }
            out.push(XattrPair {
                name: lossy(&dent.name),
                value: self.inode_of(dev, &dent)?.data,
            });
        }
        Ok(out)
    }

    /// The fscrypt policy of a path; `None` when it is not encrypted.
    pub fn encryption_policy(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Option<EncryptionPolicy>> {
        let entry = self.lookup(dev, path)?;
        let Some(ctx) = self.context(dev, &entry.ino)? else {
            return Ok(None);
        };
        let unlocked = self
            .keys
            .unlock(&ctx, u64::from(entry.ino.inum), &self.vol.sb.uuid)?
            .is_some();
        Ok(Some(EncryptionPolicy {
            version: ctx.version,
            contents_mode: ctx.contents_mode,
            filenames_mode: ctx.filenames_mode,
            flags: ctx.flags,
            master_key: match ctx.key {
                fscrypt::KeyRef::Descriptor(d) => PolicyKey::Descriptor(d),
                fscrypt::KeyRef::Identifier(i) => PolicyKey::Identifier(i),
            },
            unlocked,
        }))
    }

    /// Fill `out` (one block) with block `block` of inode `inum`; a
    /// block without a data node is a hole.
    fn read_block(
        &self,
        dev: &mut dyn BlockDevice,
        inum: u32,
        block: u64,
        key: Option<&fscrypt::FileKey>,
        out: &mut [u8],
    ) -> Result<()> {
        out.fill(0);
        let Some(value) = u32::try_from(block)
            .ok()
            .filter(|&b| b <= node::KEY_VALUE_MASK)
        else {
            return Ok(());
        };
        let leaf: Option<Leaf> =
            self.tree
                .get(&self.vol, dev, node::key(inum, node::KEY_DATA, value))?;
        let Some(leaf) = leaf else { return Ok(()) };
        let raw = self.vol.read_leaf(dev, &leaf, node::NODE_DATA)?;
        let size = node::le32(&raw, 40) as usize;
        let payload = raw
            .get(node::DATA_NODE_SZ..)
            .filter(|_| size <= out.len())
            .ok_or_else(|| invalid("data node with a bad size"))?;
        let plain = match key {
            None => decompress(node::le16(&raw, 44), payload, size)?,
            Some(key) => {
                // Compressed, padded to the cipher block, then encrypted;
                // `compr_size` is the length before padding.
                let compr_size = usize::from(node::le16(&raw, 46));
                if compr_size > payload.len() || payload.is_empty() {
                    return Err(invalid("encrypted data node with a bad compressed size"));
                }
                let mut data = payload.to_vec();
                key.decrypt_block(block, &mut data)?;
                decompress(node::le16(&raw, 44), &data[..compr_size], size)?
            }
        };
        out[..size].copy_from_slice(&plain);
        Ok(())
    }
}

/// A seekable UBIFS file. Data nodes are located through the index and
/// decoded one block at a time.
pub struct FileReader<'a> {
    fs: &'a Ubifs,
    dev: &'a mut dyn BlockDevice,
    inum: u32,
    len: u64,
    pos: u64,
    key: Option<Box<fscrypt::FileKey>>,
    /// The decoded block `cached`.
    block: Vec<u8>,
    cached: Option<u64>,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let bs = node::BLOCK_SIZE as u64;
        let mut done = 0;
        while done < buf.len() && self.pos < self.len {
            let block = self.pos / bs;
            if self.cached != Some(block) {
                self.cached = None;
                self.fs
                    .read_block(
                        self.dev,
                        self.inum,
                        block,
                        self.key.as_deref(),
                        &mut self.block,
                    )
                    .map_err(io::Error::other)?;
                self.cached = Some(block);
            }
            let within = (self.pos % bs) as usize;
            let n = (node::BLOCK_SIZE - within)
                .min(buf.len() - done)
                .min((self.len - self.pos).min(bs) as usize);
            buf[done..done + n].copy_from_slice(&self.block[within..within + n]);
            done += n;
            self.pos += n as u64;
        }
        Ok(done)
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
            io::Error::new(io::ErrorKind::InvalidInput, "ubifs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
