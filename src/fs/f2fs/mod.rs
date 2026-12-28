//! F2FS — Flash-Friendly File System. Read driver.
//!
//! ## Status
//!
//! Reading is complete for 4 KiB-block volumes:
//!
//! - Both superblock copies parsed; we accept whichever validates.
//! - Live checkpoint pack picked by version, with the CRC32 of both the
//!   head and the trailing block of each pack checked.
//! - NAT lookups: checkpoint NAT journal first, then on-disk NAT pages
//!   from whichever pack the checkpoint nominated.
//! - Every inode layout: `extra_attr`, inline xattrs (fixed or
//!   `flexible_inline_xattr` sized), inline data, inline dentries.
//! - Directory walk: dentry blocks and inline dentries, hashed lookups.
//! - File streaming via [`F2fs::open_file_reader`] through the full
//!   direct → indirect → triple-indirect chain.
//! - Compressed files (LZO, LZ4/LZ4HC, zstd, LZO-RLE; cluster sizes
//!   4..256 blocks; per-cluster checksums) — see `compress.rs`. The
//!   LZO, LZ4 and zstd codecs sit behind the crate's `lzo`, `lz4` and
//!   `zstd` features.
//! - fscrypt-encrypted files, directories and symlinks, policy v1 and
//!   v2, once the master key is supplied ([`F2fs::add_master_key`],
//!   [`F2fs::add_master_key_with_descriptor`], [`OpenOptions`]).
//!   Without the key a directory lists the kernel's no-key names (which
//!   resolve), and reading contents or symlink targets fails with a
//!   message naming the key.
//! - Multi-device volumes: [`F2fs::open_with`] takes the further
//!   devices in superblock-table order.
//! - Symlinks, device numbers, extended attributes (POSIX ACLs in the
//!   `getxattr` layout), statfs.
//!
//! ## Unsupported
//!
//! - Block sizes other than 4 KiB (16 KiB-page builds).
//! - Crash-recovery / fsync roll-forward replay: the volume is read as
//!   of its last checkpoint.
//! - fs-verity Merkle trees are not checked (contents read normally).
//! - Case-insensitive lookup in casefolded directories folds with
//!   Rust's Unicode lowercase mapping rather than the kernel's UTF-8
//!   12.1 casefold + NFD tables; exact-case names always resolve.
//! - Writing to an existing image (only a handle from
//!   [`F2fs::format`] can be written).
//!
//! ## References
//!
//! - <https://docs.kernel.org/filesystems/f2fs.html>
//! - "F2FS: A New File System for Flash Storage" — Lee et al., USENIX
//!   FAST '15.
//! - `include/linux/f2fs_fs.h`, `fs/f2fs/f2fs.h` for the on-disk layout.
//!
//! ## Implementation files
//!
//! - [`superblock`]: SB layout + load.
//! - [`checkpoint`]: CP pack discovery, CRC32 validation, NAT journal.
//! - [`nat`]: nid → physical block lookup.
//! - [`inode`]: inode + direct/indirect node block decoders.
//! - [`dir`]: dentry block + inline-dentry walker.
//! - [`mod@file`]: data-block resolver and streaming `Read`er.
//! - `compress`: compressed clusters. `xattr`: extended attributes.
//!   `device`: multi-device address translation.

pub mod checkpoint;
mod compress;
pub mod constants;
mod device;
pub mod dir;
pub mod file;
pub mod format;
pub mod inode;
pub mod nat;
pub mod rw;
pub mod size_plan;
pub mod superblock;
pub mod write;
mod xattr;

use std::io::Read;
use std::sync::Mutex;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::fscrypt;

pub use file::FileReader;
pub use format::{FormatOpts, Geometry, plan_geometry};
pub use superblock::{F2FS_MAGIC, SB_OFFSET_BACKUP, SB_OFFSET_PRIMARY, Superblock};
pub use write::Writer;

use checkpoint::Checkpoint;
use constants::{
    F2FS_BLKSIZE, F2FS_CASEFOLD_FL, F2FS_NAME_LEN, NAT_ENTRY_PER_BLOCK, NODE_FOOTER_SIZE, S_IFDIR,
    S_IFLNK, S_IFMT, S_IFREG, is_valid_data_addr,
};
use device::Span;
use dir::{RawDentry, decode_dentry_block, decode_inline_dentries};
use inode::{F2fsInode, decode_inode_block_with};

/// Probe for either F2FS superblock copy.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < SB_OFFSET_BACKUP + 4 {
        return Ok(false);
    }
    let mut head = [0u8; 4];
    dev.read_at(SB_OFFSET_PRIMARY, &mut head)?;
    if u32::from_le_bytes(head) == F2FS_MAGIC {
        return Ok(true);
    }
    dev.read_at(SB_OFFSET_BACKUP, &mut head)?;
    Ok(u32::from_le_bytes(head) == F2FS_MAGIC)
}

/// A raw fscrypt master key to unlock encrypted files with.
#[derive(Clone)]
pub struct MasterKey {
    /// The key bytes (16..=64) as given to `fscryptctl add_key` or the
    /// kernel keyring.
    pub raw: Vec<u8>,
    /// For v1 policies: the 8-byte descriptor the policies name the key
    /// by. `None` registers the key for v2 policies, under the
    /// identifier derived from the key itself.
    pub descriptor: Option<[u8; 8]>,
}

/// What [`F2fs::open_with`] needs that the image cannot supply.
#[derive(Default)]
pub struct OpenOptions {
    /// The further devices of a multi-device volume, in the order of
    /// the superblock device table (the device passed to `open_with`
    /// itself is the first row).
    pub extra_devices: Vec<Box<dyn BlockDevice>>,
    /// fscrypt master keys.
    pub master_keys: Vec<MasterKey>,
}

/// How an encryption policy names its master key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyKey {
    /// v1 `master_key_descriptor`.
    Descriptor([u8; 8]),
    /// v2 `master_key_identifier`.
    Identifier([u8; 16]),
}

/// The fscrypt policy of an encrypted inode ([`F2fs::encryption_policy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptionPolicy {
    /// Policy version, 1 or 2.
    pub version: u8,
    /// `FSCRYPT_MODE_*` of file contents (1 AES-256-XTS, 5
    /// AES-128-CBC-ESSIV, 7 SM4-XTS, 9 Adiantum).
    pub contents_mode: u8,
    /// `FSCRYPT_MODE_*` of file names (4 AES-256-CTS-CBC, 6
    /// AES-128-CTS-CBC, 8 SM4-CTS-CBC, 9 Adiantum, 10 AES-256-HCTR2).
    pub filenames_mode: u8,
    /// `FSCRYPT_POLICY_FLAGS_*`: padding in bits 0..2, `DIRECT_KEY`
    /// 0x04, `IV_INO_LBLK_64` 0x08, `IV_INO_LBLK_32` 0x10.
    pub flags: u8,
    /// The master key the policy names.
    pub master_key: PolicyKey,
    /// Whether that key has been supplied.
    pub unlocked: bool,
}

/// Encryption state of one inode.
enum Crypt {
    Plain,
    /// Encrypted, master key absent.
    Locked(fscrypt::Context),
    Unlocked(Box<fscrypt::FileKey>),
}

/// What a directory lookup compares on-disk names against.
enum Want {
    /// The stored bytes (the ciphertext in an unlocked encrypted
    /// directory).
    Raw(Vec<u8>),
    /// A no-key name of a locked directory.
    Nokey(fscrypt::NokeyName),
}

fn locked_error(what: &str, ctx: &fscrypt::Context) -> crate::Error {
    let (kind, how) = match ctx.key {
        fscrypt::KeyRef::Descriptor(_) => ("descriptor", "F2fs::add_master_key_with_descriptor"),
        fscrypt::KeyRef::Identifier(_) => ("identifier", "F2fs::add_master_key"),
    };
    crate::Error::Unsupported(format!(
        "f2fs: {what} is encrypted (fscrypt v{} policy, master key {kind} {}) and that key \
         was not supplied; add it with {how}",
        ctx.version,
        ctx.key.hex()
    ))
}

/// Case folding for lookups in casefolded directories (an approximation
/// of the kernel's UTF-8 casefold, exact for ASCII).
fn fold(name: &[u8]) -> String {
    String::from_utf8_lossy(name).to_lowercase()
}

/// Mounted F2FS volume.
///
/// The struct caches the superblock and checkpoint pack at open time so
/// every `list_path` / `open_file_reader` call is a flat sequence of
/// 4 KiB reads against the block device with no further metadata-pack
/// re-scanning. Opening through [`F2fs::format`] additionally arms a
/// [`Writer`] for in-place create / remove / flush operations.
pub struct F2fs {
    sb: Superblock,
    cp: Checkpoint,
    pub(crate) writer: Option<Writer>,
    /// fscrypt master keys supplied so far.
    keys: fscrypt::MasterKeys,
    /// The further devices of a multi-device volume. Behind a lock
    /// because the `&self` read methods need to read from them.
    extras: Mutex<Vec<Box<dyn BlockDevice>>>,
    /// [`device::device_bounds`]; empty for a single-device volume.
    bounds: Vec<u64>,
}

impl F2fs {
    /// Open the volume read-only and lock in the live checkpoint pack.
    /// A multi-device volume or one with encrypted files needs
    /// [`Self::open_with`] (or, for keys, [`Self::add_master_key`]).
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, OpenOptions::default())
    }

    /// [`Self::open`] with the inputs the image cannot supply itself.
    pub fn open_with(dev: &mut dyn BlockDevice, opts: OpenOptions) -> Result<Self> {
        let sb = superblock::load(dev)?;
        let bounds = device::device_bounds(&sb)?;
        let mut extras = opts.extra_devices;
        if extras.len() + 1 != bounds.len().max(1) {
            let paths: Vec<&str> = sb.devices.iter().map(|d| d.path.as_str()).collect();
            return Err(crate::Error::InvalidArgument(format!(
                "f2fs: the volume spans {} device(s){}{} but {} extra device(s) were supplied; \
                 pass the others, in table order, through F2fs::open_with",
                bounds.len().max(1),
                if paths.is_empty() { "" } else { ": " },
                paths.join(", "),
                extras.len()
            )));
        }
        let mut start = 0u64;
        for (i, &end) in bounds.iter().enumerate() {
            let have = match i.checked_sub(1) {
                None => dev.total_size(),
                Some(e) => extras.get(e).map_or(0, |d| d.total_size()),
            };
            if have < end - start {
                return Err(crate::Error::InvalidImage(format!(
                    "f2fs: device {i} of the volume is {have} bytes, its table row needs {}",
                    end - start
                )));
            }
            start = end;
        }
        let cp = Checkpoint::load(&mut Span::new(dev, &mut extras, &bounds), &sb)?;
        let mut me = Self {
            sb,
            cp,
            writer: None,
            keys: fscrypt::MasterKeys::new(),
            extras: Mutex::new(extras),
            bounds,
        };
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

    /// Format `dev` as a fresh F2FS volume and return a handle ready for
    /// `create_*` / `remove` / `flush` calls. Any prior content of `dev`
    /// is overwritten.
    pub fn format(dev: &mut dyn BlockDevice, opts: &FormatOpts) -> Result<Self> {
        let bs = F2FS_BLKSIZE as u64;
        let total_blocks = dev.total_size() / bs;
        let geom = format::plan_geometry(total_blocks, opts)?;
        dev.zero_range(0, geom.main_blkaddr as u64 * bs)?;
        format::write_superblocks(dev, &geom, opts)?;
        format::wipe_metadata_region(dev, &geom)?;

        let sb = superblock::load(dev)?;
        let writer = Writer::new(geom, sb.clone());
        let mut me = Self {
            sb,
            cp: Checkpoint {
                version: 0,
                user_block_count: total_blocks,
                valid_block_count: 0,
                rsvd_segment_count: 0,
                overprov_segment_count: 0,
                flags: 0,
                cp_pack_start_sum: 1,
                cp_pack_total_block_count: 2,
                cp_payload: 0,
                head_blkaddr: geom.cp_blkaddr,
                nat_ver_bitmap_bytesize: 64,
                sit_ver_bitmap_bytesize: 64,
                cur_nat_pack: 0,
                cur_sit_pack: 0,
                nat_bitmap: Vec::new(),
                nat_journal: Vec::new(),
                cur_node_segno: [0, 1, 2],
                cur_node_blkoff: [0, 0, 0],
                cur_data_segno: [3, 4, 5],
                cur_data_blkoff: [0, 0, 0],
                free_segment_count: 0,
                valid_node_count: 0,
                valid_inode_count: 0,
                next_free_nid: 0,
            },
            writer: Some(writer),
            keys: fscrypt::MasterKeys::new(),
            extras: Mutex::new(Vec::new()),
            bounds: Vec::new(),
        };
        me.flush(dev)?;
        me.cp = Checkpoint::load(dev, &me.sb)?;
        Ok(me)
    }

    /// Create a regular file at `path` populated from `src`. The parent
    /// directory must exist; the leaf must not. Returns the new nid.
    pub fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        src: crate::fs::FileSource,
        meta: crate::fs::FileMeta,
    ) -> Result<u32> {
        self.writer_mut()?.add_file(dev, path, src, meta)
    }

    /// Create a directory at `path`.
    pub fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<u32> {
        self.writer_mut()?.add_dir(dev, path, meta)
    }

    /// Create a symbolic link.
    pub fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        target: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<u32> {
        self.writer_mut()?.add_symlink(dev, path, target, meta)
    }

    /// Create a hard link at `dst` pointing at the inode currently
    /// addressed by `src`. The two paths share an inode and `i_links` on
    /// that inode is bumped. `src` must be a non-directory, non-symlink
    /// path created in the current writer session (fresh-image semantics —
    /// see [`Writer::add_hardlink`] docs).
    pub fn create_hardlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        src: &std::path::Path,
        dst: &std::path::Path,
    ) -> Result<u32> {
        self.writer_mut()?.add_hardlink(dev, src, dst)
    }

    /// Create a device / FIFO / socket node.
    pub fn create_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: crate::fs::FileMeta,
    ) -> Result<u32> {
        self.writer_mut()?
            .add_device(dev, path, kind, major, minor, meta)
    }

    /// Remove a file / empty directory / symlink. Non-empty directories
    /// are rejected with [`crate::Error::InvalidArgument`].
    pub fn remove(&mut self, dev: &mut dyn BlockDevice, path: &std::path::Path) -> Result<()> {
        self.writer_mut()?.remove(dev, path)
    }

    /// Persist in-memory writer state to `dev`. Idempotent. No-op on
    /// read-only handles.
    pub fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let Some(w) = self.writer.as_mut() else {
            return Ok(());
        };
        w.flush(dev)?;
        if let Ok(cp) = Checkpoint::load(dev, &self.sb) {
            self.cp = cp;
        }
        Ok(())
    }

    fn writer_mut(&mut self) -> Result<&mut Writer> {
        self.writer.as_mut().ok_or_else(|| {
            crate::Error::Unsupported(
                "f2fs: handle opened read-only; use F2fs::format for write access".into(),
            )
        })
    }

    pub fn total_bytes(&self) -> u64 {
        self.sb.block_count << self.sb.log_blocksize
    }

    pub fn block_size(&self) -> u32 {
        1u32 << self.sb.log_blocksize
    }

    pub fn volume_name(&self) -> &str {
        &self.sb.volume_name
    }

    pub fn superblock(&self) -> &Superblock {
        &self.sb
    }

    pub fn checkpoint(&self) -> &Checkpoint {
        &self.cp
    }

    /// Filesystem totals as `statfs(2)` reports them for the mounted
    /// volume (kernel `f2fs_statfs`, with no mount-time reservations).
    pub fn stats(&self) -> crate::fs::StatFs {
        let user = self.cp.user_block_count;
        let free = user.saturating_sub(self.cp.valid_block_count);
        let nat_blocks = ((self.sb.segment_count_nat / 2) as u64) << self.sb.log_blocks_per_seg;
        let nodes = (nat_blocks * NAT_ENTRY_PER_BLOCK as u64).saturating_sub(3);
        let (inodes, inodes_free) = if nodes > user {
            (user, free)
        } else {
            (
                nodes,
                nodes
                    .saturating_sub(self.cp.valid_node_count as u64)
                    .min(free),
            )
        };
        crate::fs::StatFs {
            block_size: self.sb.block_size(),
            blocks: self
                .sb
                .block_count
                .saturating_sub(self.sb.segment0_blkaddr as u64),
            blocks_free: free,
            blocks_avail: free,
            inodes,
            inodes_free,
            name_max: F2FS_NAME_LEN as u32,
        }
    }

    /// Run `f` against the volume's whole block address space: `dev`
    /// itself for a single-device volume, `dev` followed by the extra
    /// devices otherwise.
    fn with_dev<R>(
        &self,
        dev: &mut dyn BlockDevice,
        f: impl FnOnce(&mut dyn BlockDevice) -> Result<R>,
    ) -> Result<R> {
        if self.bounds.is_empty() {
            return f(dev);
        }
        let mut extras = self.extras.lock().map_err(|_| {
            crate::Error::InvalidArgument("f2fs: a reader of this volume panicked".into())
        })?;
        f(&mut Span::new(dev, &mut extras, &self.bounds))
    }

    /// Resolve a posix-style path (`/a/b/c`) to its node id, starting at
    /// the root. In an encrypted directory whose key is absent, the
    /// components are the no-key names [`Self::list_path`] returns.
    pub fn resolve_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u32> {
        self.with_dev(dev, |dev| self.resolve_on(dev, path))
    }

    fn resolve_on(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u32> {
        let mut ino = self.sb.root_ino;
        for comp in path.split('/') {
            if comp.is_empty() {
                continue;
            }
            let (inode_block, inode) = self.inode_on(dev, ino)?;
            if inode.mode & S_IFMT != S_IFDIR {
                return Err(crate::Error::InvalidArgument(format!(
                    "f2fs: '{path}': '{comp}' parent is not a directory"
                )));
            }
            let Some(found) = self.lookup_on(dev, ino, &inode, &inode_block, comp.as_bytes())?
            else {
                return Err(crate::Error::InvalidArgument(format!(
                    "f2fs: '{path}': '{comp}' not found"
                )));
            };
            ino = found;
        }
        Ok(ino)
    }

    /// Read the inode block for `nid`, return both the raw 4 KiB block
    /// (needed for the inline-dentry / inline-data payload area) and the
    /// decoded metadata view.
    pub fn read_inode(&self, dev: &mut dyn BlockDevice, nid: u32) -> Result<(Vec<u8>, F2fsInode)> {
        self.with_dev(dev, |dev| self.inode_on(dev, nid))
    }

    fn inode_on(&self, dev: &mut dyn BlockDevice, nid: u32) -> Result<(Vec<u8>, F2fsInode)> {
        let buf = self.node_block_on(dev, nid)?;
        let flexible = self.sb.feature & constants::F2FS_FEATURE_FLEXIBLE_INLINE_XATTR != 0;
        let inode = decode_inode_block_with(&buf, flexible)?;
        Ok((buf, inode))
    }

    fn node_block_on(&self, dev: &mut dyn BlockDevice, nid: u32) -> Result<Vec<u8>> {
        let addr = nat::lookup_node(dev, &self.sb, &self.cp, nid)?;
        let mut buf = vec![0u8; F2FS_BLKSIZE];
        dev.read_at(addr.block as u64 * self.sb.block_size() as u64, &mut buf)?;
        Ok(buf)
    }

    /// Every xattr entry of an inode, internal ones included.
    fn raw_xattrs_on(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &F2fsInode,
        inode_block: &[u8],
    ) -> Result<Vec<xattr::RawXattr>> {
        let mut stream = inode.inline_xattr_region(inode_block).to_vec();
        if inode.xattr_nid != 0 {
            let node = self.node_block_on(dev, inode.xattr_nid)?;
            stream.extend_from_slice(&node[..F2FS_BLKSIZE - NODE_FOOTER_SIZE]);
        }
        xattr::parse(&stream)
    }

    /// Encryption state of inode `ino`.
    fn crypt_on(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u32,
        inode: &F2fsInode,
        inode_block: &[u8],
    ) -> Result<Crypt> {
        if !inode.is_encrypted() {
            return Ok(Crypt::Plain);
        }
        let raw = self
            .raw_xattrs_on(dev, inode, inode_block)?
            .into_iter()
            .find(|x| x.index == xattr::INDEX_ENCRYPTION && x.name == b"c")
            .ok_or_else(|| {
                crate::Error::InvalidImage(format!(
                    "f2fs: inode {ino} is marked encrypted but has no encryption context"
                ))
            })?;
        let ctx = fscrypt::Context::parse(&raw.value)?;
        Ok(match self.keys.unlock(&ctx, ino as u64, &self.sb.uuid)? {
            Some(key) => Crypt::Unlocked(Box::new(key)),
            None => Crypt::Locked(ctx),
        })
    }

    /// The fscrypt policy of the file or directory at `path`, `None`
    /// when it is not encrypted. Tells which master key to supply.
    pub fn encryption_policy(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Option<EncryptionPolicy>> {
        self.with_dev(dev, |dev| {
            let ino = self.resolve_on(dev, path)?;
            let (block, inode) = self.inode_on(dev, ino)?;
            if !inode.is_encrypted() {
                return Ok(None);
            }
            let raw = self
                .raw_xattrs_on(dev, &inode, &block)?
                .into_iter()
                .find(|x| x.index == xattr::INDEX_ENCRYPTION && x.name == b"c")
                .ok_or_else(|| {
                    crate::Error::InvalidImage(format!(
                        "f2fs: inode {ino} is marked encrypted but has no encryption context"
                    ))
                })?;
            let ctx = fscrypt::Context::parse(&raw.value)?;
            let unlocked = self.keys.unlock(&ctx, ino as u64, &self.sb.uuid)?.is_some();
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
        })
    }

    /// Find `name` in a directory and return its inode number.
    ///
    /// Block dentries are looked up the way the kernel's `f2fs_find_entry`
    /// does: only the hash bucket the name falls in, level by level up to
    /// `i_current_depth` — a couple of blocks per level instead of the
    /// whole directory. The hash is the TEA hash of the stored name (the
    /// ciphertext in an encrypted directory), of the folded name in a
    /// casefolded one, the keyed SipHash of the folded name in an
    /// encrypted+casefolded one, and the hash a no-key name carries in a
    /// locked one. A name the buckets don't hold (a non-ASCII name in a
    /// casefolded directory, or an image laid out by a tool that ignores
    /// the hash) falls back to a full scan, so results never differ from
    /// [`Self::list_inode`].
    fn lookup_on(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u32,
        inode: &F2fsInode,
        inode_block: &[u8],
        name: &[u8],
    ) -> Result<Option<u32>> {
        let crypt = self.crypt_on(dev, ino, inode, inode_block)?;
        let casefold = inode.flags & F2FS_CASEFOLD_FL != 0;
        let dots = name == b"." || name == b"..";
        // The folded form the hash of a casefolded directory is taken
        // over; only ASCII folds without the kernel's tables.
        let folded = (casefold && name.is_ascii()).then(|| name.to_ascii_lowercase());
        let (want, hash) = match &crypt {
            Crypt::Plain => {
                let hash = match (&folded, casefold) {
                    (Some(f), _) => Some(dir::f2fs_dentry_hash(f)),
                    (None, true) => None,
                    (None, false) => Some(dir::f2fs_dentry_hash(name)),
                };
                (Want::Raw(name.to_vec()), hash)
            }
            Crypt::Unlocked(_) if dots => (Want::Raw(name.to_vec()), Some(0)),
            Crypt::Unlocked(key) => {
                let Ok(ct) = key.encrypt_name(name) else {
                    return Ok(None);
                };
                let hash = match (&folded, casefold) {
                    (Some(f), _) => key.dirhash(f).map(|h| h as u32),
                    (None, true) => None,
                    (None, false) => Some(dir::f2fs_dentry_hash(&ct)),
                };
                (Want::Raw(ct), hash)
            }
            Crypt::Locked(_) if dots => (Want::Raw(name.to_vec()), Some(0)),
            Crypt::Locked(_) => {
                let Some(nk) = std::str::from_utf8(name)
                    .ok()
                    .and_then(fscrypt::nokey_name_decode)
                else {
                    return Ok(None);
                };
                let hash = nk.hash;
                (Want::Nokey(nk), Some(hash))
            }
        };
        let folded_name = casefold.then(|| fold(name));
        let is_match = |e: &RawDentry| -> bool {
            match &want {
                Want::Nokey(nk) => nk.matches(&e.name),
                Want::Raw(w) => {
                    if e.name == *w {
                        return true;
                    }
                    // Case-insensitive match on the plaintext name. Names
                    // that fold alike share the dentry hash, so when the
                    // hash is known only those entries need a closer look.
                    let Some(target) = &folded_name else {
                        return false;
                    };
                    if hash.is_some_and(|h| h != e.hash) {
                        return false;
                    }
                    match &crypt {
                        Crypt::Plain => fold(&e.name) == *target,
                        Crypt::Unlocked(key) => key
                            .decrypt_name(&e.name)
                            .is_ok_and(|plain| fold(&plain) == *target),
                        Crypt::Locked(_) => false,
                    }
                }
            }
        };
        let find = |entries: Vec<RawDentry>| entries.into_iter().find(|e| is_match(e));
        if inode.is_inline_dentry() {
            return Ok(find(decode_inline_dentries(inode, inode_block)?).map(|e| e.ino));
        }
        let total_blocks = inode.size.div_ceil(F2FS_BLKSIZE as u64);
        let depth = inode.current_depth;
        if let Some(hash) = hash
            && depth > 0
            && depth <= dir::MAX_DIR_HASH_DEPTH
            && total_blocks <= self.sb.block_count
        {
            let mut nodes = file::NodeCache::default();
            let mut buf = vec![0u8; F2FS_BLKSIZE];
            for level in 0..depth {
                let nbucket = dir::dir_buckets(level, inode.dir_level);
                let first = dir::dir_block_index(level, inode.dir_level, hash % nbucket);
                if first >= total_blocks {
                    break;
                }
                let end = (first + dir::bucket_blocks(level) as u64).min(total_blocks);
                for i in first..end {
                    let phys = file::map_block(dev, &self.sb, &self.cp, inode, i, &mut nodes)?;
                    if !is_valid_data_addr(phys) {
                        continue;
                    }
                    dev.read_at(phys as u64 * self.sb.block_size() as u64, &mut buf)?;
                    if let Some(e) = find(decode_dentry_block(&buf)?) {
                        return Ok(Some(e.ino));
                    }
                }
            }
        }
        Ok(find(self.dentries_on(dev, inode, inode_block)?).map(|e| e.ino))
    }

    /// List the entries of a directory inode (handles inline + block).
    /// Names are the stored bytes: ciphertext in an encrypted directory.
    pub fn list_inode(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &F2fsInode,
        inode_block: &[u8],
    ) -> Result<Vec<RawDentry>> {
        self.with_dev(dev, |dev| self.dentries_on(dev, inode, inode_block))
    }

    fn dentries_on(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &F2fsInode,
        inode_block: &[u8],
    ) -> Result<Vec<RawDentry>> {
        if inode.is_inline_dentry() {
            return decode_inline_dentries(inode, inode_block);
        }
        // Walk every populated data block in the directory's logical
        // sequence. Each 4 KiB block decodes independently — we just
        // concatenate the dentries. `inode.size` is attacker-controlled;
        // a directory cannot legitimately span more blocks than the volume
        // holds, so reject an oversized `i_size` before looping over it.
        let total_blocks = inode.size.div_ceil(F2FS_BLKSIZE as u64);
        if total_blocks > self.sb.block_count {
            return Err(crate::Error::InvalidImage(format!(
                "f2fs: directory i_size {} spans {total_blocks} blocks, exceeds volume block_count {}",
                inode.size, self.sb.block_count
            )));
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; F2FS_BLKSIZE];
        let mut nodes = file::NodeCache::default();
        for i in 0..total_blocks {
            let phys = file::map_block(dev, &self.sb, &self.cp, inode, i, &mut nodes)?;
            if !is_valid_data_addr(phys) {
                continue;
            }
            dev.read_at(phys as u64 * self.sb.block_size() as u64, &mut buf)?;
            let entries = decode_dentry_block(&buf)?;
            out.extend(entries);
        }
        Ok(out)
    }

    /// List the entries at `path`. Names in an encrypted directory are
    /// decrypted when its master key was supplied; otherwise they are
    /// the no-key names the kernel shows (base64url of the dentry hash
    /// and ciphertext), which [`Self::resolve_path`] accepts back.
    pub fn list_path(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        self.with_dev(dev, |dev| {
            let ino = self.resolve_on(dev, path)?;
            let (inode_block, inode) = self.inode_on(dev, ino)?;
            if inode.mode & S_IFMT != S_IFDIR {
                return Err(crate::Error::InvalidArgument(format!(
                    "f2fs: '{path}' is not a directory"
                )));
            }
            let crypt = self.crypt_on(dev, ino, &inode, &inode_block)?;
            // Hide "." and ".." from user-visible listings — the on-disk
            // entries are there for fsck.f2fs but applications normally
            // expect them filtered out (matching `ls -A` behavior).
            self.dentries_on(dev, &inode, &inode_block)?
                .into_iter()
                .filter(|d| d.name.as_slice() != b"." && d.name.as_slice() != b"..")
                .map(|mut d| {
                    match &crypt {
                        Crypt::Plain => {}
                        Crypt::Unlocked(key) => d.name = key.decrypt_name(&d.name)?,
                        Crypt::Locked(_) => {
                            d.name = fscrypt::nokey_name_encode(d.hash, 0, &d.name).into_bytes();
                        }
                    }
                    Ok(d.into_dir_entry())
                })
                .collect()
        })
    }

    /// Open a regular file at `path` for streaming reads. Returns a
    /// boxed `Read` borrowing both `self` (the cached SB + CP) and the
    /// device.
    pub fn open_file_reader<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<Box<dyn Read + 'a>> {
        let r = self.open_file_seekable(dev, path)?;
        Ok(Box::new(r))
    }

    /// Like [`Self::open_file_reader`] but returns the concrete
    /// [`FileReader`] type so callers can `Seek` on it. Backs
    /// [`crate::fs::Filesystem::open_file_ro`]. An encrypted file whose
    /// master key was not supplied is refused.
    pub fn open_file_seekable<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let (inode_block, inode, key) = self.with_dev(dev, |dev| {
            let ino = self.resolve_on(dev, path)?;
            let (inode_block, inode) = self.inode_on(dev, ino)?;
            if inode.mode & S_IFMT != S_IFREG {
                return Err(crate::Error::InvalidArgument(format!(
                    "f2fs: '{path}' is not a regular file"
                )));
            }
            let key = match self.crypt_on(dev, ino, &inode, &inode_block)? {
                Crypt::Plain => None,
                Crypt::Unlocked(key) => Some(*key),
                Crypt::Locked(ctx) => return Err(locked_error(&format!("'{path}'"), &ctx)),
            };
            Ok((inode_block, inode, key))
        })?;
        let (sb, cp) = (self.sb.clone(), self.cp.clone());
        let extras = self.extras.get_mut().map_err(|_| {
            crate::Error::InvalidArgument("f2fs: a reader of this volume panicked".into())
        })?;
        Ok(FileReader::new(
            Span::new(dev, extras, &self.bounds),
            sb,
            cp,
            inode_block,
            inode,
            key,
        ))
    }

    /// The target of the symbolic link at `path`. An encrypted symlink
    /// needs its master key, as on a mounted volume.
    pub fn read_symlink(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        self.with_dev(dev, |dev| {
            let ino = self.resolve_on(dev, path)?;
            let (block, inode) = self.inode_on(dev, ino)?;
            if inode.mode & S_IFMT != S_IFLNK {
                return Err(crate::Error::InvalidArgument(format!(
                    "f2fs: '{path}' is not a symbolic link"
                )));
            }
            let target = match self.crypt_on(dev, ino, &inode, &block)? {
                Crypt::Locked(ctx) => return Err(locked_error(&format!("'{path}'"), &ctx)),
                crypt => self.symlink_target_on(dev, &inode, &block, &crypt)?,
            };
            Ok(String::from_utf8_lossy(&target).into_owned())
        })
    }

    /// Bytes of a symlink's target. The body is at most one block: the
    /// inline area or logical block 0.
    fn symlink_target_on(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &F2fsInode,
        inode_block: &[u8],
        crypt: &Crypt,
    ) -> Result<Vec<u8>> {
        if inode.size > F2FS_BLKSIZE as u64 {
            return Err(crate::Error::InvalidImage(format!(
                "f2fs: symlink body of {} bytes exceeds one block",
                inode.size
            )));
        }
        let body = if inode.is_inline_data() {
            inode.inline_payload(inode_block).to_vec()
        } else {
            let phys = file::logical_to_physical(dev, &self.sb, &self.cp, inode, 0)?;
            let mut buf = vec![0u8; F2FS_BLKSIZE];
            if is_valid_data_addr(phys) {
                dev.read_at(phys as u64 * self.sb.block_size() as u64, &mut buf)?;
            }
            buf
        };
        match crypt {
            Crypt::Unlocked(key) => key.decrypt_symlink(&body),
            _ => {
                let mut target = body;
                target.truncate(inode.size as usize);
                if let Some(n) = target.iter().position(|&b| b == 0) {
                    target.truncate(n);
                }
                Ok(target)
            }
        }
    }

    /// The extended attributes of `path` as `listxattr` / `getxattr`
    /// show them: `user.`, `trusted.`, `security.`, `system.advise` and
    /// the POSIX ACLs (converted to the `posix_acl_xattr` layout). The
    /// encryption context and verity descriptor are internal and
    /// hidden, as on a mounted volume.
    pub fn xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Vec<crate::fs::XattrPair>> {
        self.with_dev(dev, |dev| {
            let ino = self.resolve_on(dev, path)?;
            let (block, inode) = self.inode_on(dev, ino)?;
            Ok(self
                .raw_xattrs_on(dev, &inode, &block)?
                .iter()
                .filter_map(|x| {
                    Some(crate::fs::XattrPair {
                        name: xattr::user_visible_name(x)?,
                        value: xattr::user_visible_value(x),
                    })
                })
                .collect())
        })
    }

    /// `stat` of `path`.
    pub fn attrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<crate::fs::FileAttrs> {
        use constants as c;
        self.with_dev(dev, |dev| {
            let ino = self.resolve_on(dev, path)?;
            let (block, inode) = self.inode_on(dev, ino)?;
            let kind = match inode.mode & c::S_IFMT {
                c::S_IFREG => crate::fs::EntryKind::Regular,
                c::S_IFDIR => crate::fs::EntryKind::Dir,
                c::S_IFLNK => crate::fs::EntryKind::Symlink,
                c::S_IFCHR => crate::fs::EntryKind::Char,
                c::S_IFBLK => crate::fs::EntryKind::Block,
                c::S_IFIFO => crate::fs::EntryKind::Fifo,
                c::S_IFSOCK => crate::fs::EntryKind::Socket,
                _ => crate::fs::EntryKind::Regular,
            };
            // Device nodes store their dev_t in the inode's first block
            // pointers, exactly as __get_inode_rdev() reads it: the
            // first address holds old_encode_dev() when the numbers fit
            // 8+8 bits, otherwise it is zero and the second holds
            // new_encode_dev(). The two encodings agree whenever the old
            // one is usable, so either slot yields the same packed value
            // we report.
            let rdev = match kind {
                crate::fs::EntryKind::Char | crate::fs::EntryKind::Block => {
                    match inode.data_addr(0) {
                        0 => inode.data_addr(1),
                        old => old,
                    }
                }
                _ => 0,
            };
            // An encrypted symlink's i_size counts the ciphertext; a
            // mounted volume reports the target's length once unlocked.
            let mut size = inode.size;
            if kind == crate::fs::EntryKind::Symlink
                && let Ok(crypt @ Crypt::Unlocked(_)) = self.crypt_on(dev, ino, &inode, &block)
                && let Ok(target) = self.symlink_target_on(dev, &inode, &block, &crypt)
            {
                size = target.len() as u64;
            }
            Ok(crate::fs::FileAttrs {
                kind,
                mode: inode.mode & 0o7777,
                uid: inode.uid,
                gid: inode.gid,
                size,
                // i_blocks counts the inode's own block too; inline
                // file data and inline dentries are reported as the
                // sectors their bytes would take (`f2fs_getattr`).
                blocks: inode.blocks.saturating_sub(1).saturating_mul(8)
                    + if (kind == crate::fs::EntryKind::Regular && inode.is_inline_data())
                        || inode.is_inline_dentry()
                    {
                        inode.size.div_ceil(512)
                    } else {
                        0
                    },
                nlink: inode.links,
                atime: inode.atime,
                mtime: inode.mtime,
                ctime: inode.ctime,
                rdev,
                inode: ino,
            })
        })
    }
}

impl crate::fs::FilesystemFactory for F2fs {
    type FormatOpts = FormatOpts;

    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format(dev, opts)
    }

    fn size_plan(_opts: &Self::FormatOpts) -> Option<Box<dyn crate::fs::FsSizePlan>> {
        Some(Box::new(size_plan::F2fsSizePlan::new()))
    }

    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open(dev)
    }
}

impl crate::fs::Filesystem for F2fs {
    // Consumes the FileSource during create_file, so let the
    // streaming repack buffer small files in memory instead of
    // spilling each to a temp file (see create_file_streaming).
    fn streams_immediately(&self) -> bool {
        true
    }

    /// F2FS's writer accumulates the entire filesystem in memory and
    /// serializes it from scratch at flush (NAT both halves, fresh-image
    /// cursegs), so it can only mutate the handle returned by
    /// [`F2fs::format`] — where the writer is armed. A handle from
    /// [`F2fs::open`] is read-only: the on-disk image isn't re-openable
    /// as writable, so it reports `Immutable` and the generic
    /// `require_mutable` guard rejects `add` / `rm` / `mkdir` cleanly
    /// (typed `Error::Immutable`) instead of failing deep inside the
    /// writer. Contrast NTFS / XFS / HFS+, whose writers mutate the disk
    /// incrementally and reconstruct their state on reopen.
    fn mutation_capability(&self) -> crate::fs::MutationCapability {
        if self.writer.is_some() {
            crate::fs::MutationCapability::Mutable
        } else {
            crate::fs::MutationCapability::Immutable
        }
    }

    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        src: crate::fs::FileSource,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.create_file(dev, path, src, meta).map(|_| ())
    }

    /// Stream a borrowed body forward into a fresh inode — no buffering.
    fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        body: &mut dyn std::io::Read,
        len: u64,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.writer_mut()?
            .add_file_from_reader(dev, path, body, len, meta)
            .map(|_| ())
    }

    fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.create_dir(dev, path, meta).map(|_| ())
    }

    fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        target: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.create_symlink(dev, path, target, meta).map(|_| ())
    }

    fn create_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.create_device(dev, path, kind, major, minor, meta)
            .map(|_| ())
    }

    fn remove(&mut self, dev: &mut dyn BlockDevice, path: &std::path::Path) -> Result<()> {
        self.remove(dev, path)
    }

    fn list(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("f2fs: non-UTF-8 path".into()))?;
        self.list_path(dev, s)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn Read + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("f2fs: non-UTF-8 path".into()))?;
        self.open_file_reader(dev, s)
    }

    fn getattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<crate::fs::FileAttrs> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("f2fs: non-UTF-8 path".into()))?;
        self.attrs(dev, s)
    }

    fn read_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<std::path::PathBuf> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("f2fs: non-UTF-8 path".into()))?;
        Self::read_symlink(self, dev, s).map(std::path::PathBuf::from)
    }

    fn list_xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::XattrPair>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("f2fs: non-UTF-8 path".into()))?;
        self.xattrs(dev, s)
    }

    fn statfs(&mut self, _dev: &mut dyn BlockDevice) -> Result<crate::fs::StatFs> {
        Ok(self.stats())
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn crate::fs::FileReadHandle + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("f2fs: non-UTF-8 path".into()))?;
        let r = self.open_file_seekable(dev, s)?;
        Ok(Box::new(r))
    }

    fn open_file_rw<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
        flags: crate::fs::OpenFlags,
        meta: Option<crate::fs::FileMeta>,
    ) -> Result<Box<dyn crate::fs::FileHandle + 'a>> {
        let handle = rw::F2fsFileHandle::open(self, dev, path, flags, meta)?;
        Ok(Box::new(handle))
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        Self::flush(self, dev)
    }
}

#[cfg(test)]
mod tests {
    use super::checkpoint::{
        Checkpoint, NatJournalEntry, encode_cp_head, encode_nat_journal_block,
    };
    use super::constants::{
        ADDRS_PER_BLOCK, ADDRS_PER_INODE, F2FS_BLKSIZE, F2FS_DATA_EXIST, F2FS_FT_DIR,
        F2FS_FT_REG_FILE, F2FS_INLINE_DATA, F2FS_INLINE_DENTRY, NR_DENTRY_IN_BLOCK, S_IFDIR,
        S_IFREG,
    };
    use super::dir::{RawDentry, encode_dentry_block, encode_inline_dentries_payload};
    use super::inode::{F2fsInode, encode_direct_node, encode_indirect_node, encode_inode_block};
    use super::nat::encode_nat_entry;
    use super::superblock::F2FS_MAGIC;
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::EntryKind;

    /// Layout knobs for [`build_image`].
    struct ImageLayout {
        blocks: u64,
        sb_blocks: u32,      // 2 (primary + backup)
        cp_segs: u32,        // 1
        sit_segs: u32,       // 1
        nat_segs: u32,       // 2 (1 even pack + 1 odd pack)
        ssa_segs: u32,       // 1
        blocks_per_seg: u32, // 1 → tiny test image (smallest legal value here)
    }

    impl ImageLayout {
        fn default_tiny() -> Self {
            Self {
                blocks: 256,
                sb_blocks: 2,
                cp_segs: 2, // two packs
                sit_segs: 1,
                nat_segs: 2,
                ssa_segs: 1,
                blocks_per_seg: 4,
            }
        }
    }

    /// Build a synthetic, internally consistent F2FS image whose
    /// root directory holds the given entries. Each entry references an
    /// inode whose body is provided by the caller.
    fn build_image(
        layout: &ImageLayout,
        root_entries: &[(String, F2fsInode, Option<Vec<u8>>)],
    ) -> MemoryBackend {
        let bs = F2FS_BLKSIZE as u64;
        let dev_size = layout.blocks * bs;
        let mut dev = MemoryBackend::new(dev_size);

        // Region geometry. Block-addressed.
        let cp_blkaddr = layout.sb_blocks; // right after the two SB blocks
        let sit_blkaddr = cp_blkaddr + layout.cp_segs * layout.blocks_per_seg;
        let nat_blkaddr = sit_blkaddr + layout.sit_segs * layout.blocks_per_seg;
        let ssa_blkaddr = nat_blkaddr + layout.nat_segs * layout.blocks_per_seg;
        let main_blkaddr = ssa_blkaddr + layout.ssa_segs * layout.blocks_per_seg;
        let main_segs = (layout.blocks as u32 - main_blkaddr) / layout.blocks_per_seg;

        // ---- superblock ----
        let mut sb_buf = vec![0u8; 0x400];
        sb_buf[0..4].copy_from_slice(&F2FS_MAGIC.to_le_bytes());
        sb_buf[4..6].copy_from_slice(&1u16.to_le_bytes());
        sb_buf[6..8].copy_from_slice(&15u16.to_le_bytes());
        sb_buf[8..12].copy_from_slice(&9u32.to_le_bytes()); // log_sectorsize
        sb_buf[0x10..0x14].copy_from_slice(&12u32.to_le_bytes()); // log_blocksize
        let log_bps = layout.blocks_per_seg.trailing_zeros();
        sb_buf[0x14..0x18].copy_from_slice(&log_bps.to_le_bytes());
        sb_buf[0x18..0x1C].copy_from_slice(&1u32.to_le_bytes()); // segs_per_sec
        sb_buf[0x1C..0x20].copy_from_slice(&1u32.to_le_bytes()); // secs_per_zone
        sb_buf[0x24..0x2C].copy_from_slice(&layout.blocks.to_le_bytes());
        sb_buf[0x2C..0x30].copy_from_slice(&main_segs.to_le_bytes()); // section_count
        sb_buf[0x30..0x34].copy_from_slice(
            &(main_segs + layout.cp_segs + layout.sit_segs + layout.nat_segs + layout.ssa_segs)
                .to_le_bytes(),
        );
        sb_buf[0x34..0x38].copy_from_slice(&layout.cp_segs.to_le_bytes());
        sb_buf[0x38..0x3C].copy_from_slice(&layout.sit_segs.to_le_bytes());
        sb_buf[0x3C..0x40].copy_from_slice(&layout.nat_segs.to_le_bytes());
        sb_buf[0x40..0x44].copy_from_slice(&layout.ssa_segs.to_le_bytes());
        sb_buf[0x44..0x48].copy_from_slice(&main_segs.to_le_bytes());
        sb_buf[0x48..0x4C].copy_from_slice(&0u32.to_le_bytes()); // segment0_blkaddr
        sb_buf[0x4C..0x50].copy_from_slice(&cp_blkaddr.to_le_bytes());
        sb_buf[0x50..0x54].copy_from_slice(&sit_blkaddr.to_le_bytes());
        sb_buf[0x54..0x58].copy_from_slice(&nat_blkaddr.to_le_bytes());
        sb_buf[0x58..0x5C].copy_from_slice(&ssa_blkaddr.to_le_bytes());
        sb_buf[0x5C..0x60].copy_from_slice(&main_blkaddr.to_le_bytes());
        sb_buf[0x60..0x64].copy_from_slice(&3u32.to_le_bytes()); // root_ino
        sb_buf[0x64..0x68].copy_from_slice(&1u32.to_le_bytes()); // node_ino
        sb_buf[0x68..0x6C].copy_from_slice(&2u32.to_le_bytes()); // meta_ino
        // volume_name = "test" at 0x7C
        let name = "test".encode_utf16().collect::<Vec<u16>>();
        for (i, c) in name.iter().enumerate() {
            sb_buf[0x7C + i * 2..0x7C + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
        }
        dev.write_at(SB_OFFSET_PRIMARY, &sb_buf).unwrap();
        dev.write_at(SB_OFFSET_BACKUP, &sb_buf).unwrap();

        // ---- main-area allocator ----
        let mut next_main_blk = main_blkaddr;
        let mut alloc = || {
            let b = next_main_blk;
            next_main_blk += 1;
            assert!(next_main_blk < layout.blocks as u32);
            b
        };

        // Allocate physical blocks for every entry's inode and body.
        // Build the root dentry block first so we can compute its physical block.
        let mut nat_entries: Vec<NatJournalEntry> = Vec::new();
        let root_ino = 3u32;

        // Pre-allocate inode blocks (one per inode) + body blocks.
        let mut inode_blocks: Vec<(u32, F2fsInode, Option<Vec<u8>>, u32)> = Vec::new();
        // (nid, inode-meta, optional body bytes, inode physical block)
        // First the children:
        let mut child_entries_for_dir: Vec<RawDentry> = Vec::new();
        // Self-entries "." and ".." (only when there's space; not strictly required by our reader)
        for (child_nid, (name, ino, body)) in (100u32..).zip(root_entries.iter()) {
            let phys_inode = alloc();
            let ft = if ino.mode & S_IFMT == S_IFDIR {
                F2FS_FT_DIR
            } else {
                F2FS_FT_REG_FILE
            };
            child_entries_for_dir.push(RawDentry {
                hash: 0,
                ino: child_nid,
                file_type: ft,
                name: name.as_bytes().to_vec(),
            });
            inode_blocks.push((child_nid, ino.clone(), body.clone(), phys_inode));
        }
        // Now allocate the root inode + (optionally) the root dentry block.
        let root_phys_inode = alloc();
        let mut root_inode = F2fsInode {
            mode: S_IFDIR | 0o755,
            size: 0,
            uid: 0,
            gid: 0,
            links: 2,
            atime: 0,
            ctime: 0,
            mtime: 0,
            blocks: 1,
            generation: 0,
            flags: 0,
            inline_flags: 0,
            i_addr: [0; super::constants::ADDRS_PER_INODE],
            i_nid: [0; super::constants::NIDS_PER_INODE],
            ..F2fsInode::default()
        };
        let want_inline_root = child_entries_for_dir.iter().all(|e| e.name.len() <= 8)
            && child_entries_for_dir.len() <= 4;
        if want_inline_root {
            // Pack into the inline area.
            root_inode.inline_flags |= F2FS_INLINE_DENTRY;
            root_inode.size = F2FS_BLKSIZE as u64; // doesn't matter, list path doesn't use size for inline
        } else {
            let root_dir_blk = alloc();
            let buf = encode_dentry_block(&child_entries_for_dir);
            dev.write_at(root_dir_blk as u64 * bs, &buf).unwrap();
            root_inode.size = F2FS_BLKSIZE as u64;
            root_inode.i_addr[0] = root_dir_blk;
        }

        // Now write each child's body (data blocks) + inode block.
        for (nid, mut ino, body, phys_inode) in inode_blocks {
            if let Some(bytes) = &body
                && !ino.is_inline_data()
                && !bytes.is_empty()
            {
                for (i, chunk) in bytes.chunks(F2FS_BLKSIZE).enumerate() {
                    let phys = alloc();
                    let mut blk = vec![0u8; F2FS_BLKSIZE];
                    blk[..chunk.len()].copy_from_slice(chunk);
                    dev.write_at(phys as u64 * bs, &blk).unwrap();
                    if i < super::constants::ADDRS_PER_INODE {
                        ino.i_addr[i] = phys;
                    }
                }
            }
            let blk = encode_inode_block(&ino);
            dev.write_at(phys_inode as u64 * bs, &blk).unwrap();
            nat_entries.push(NatJournalEntry {
                nid,
                ino: nid,
                block_addr: phys_inode,
                version: 0,
            });
        }

        // Write inline-dentry payload INTO root inode block (after encode) if applicable.
        if root_inode.inline_flags & F2FS_INLINE_DENTRY != 0 {
            // Encode the inode block first, then overlay the inline dentry region
            // at I_ADDR_OFFSET + 4 (i_addr[DEF_INLINE_RESERVED_SIZE]).
            // Layout: bitmap | reserved | dentries | names.
            let mut blk = encode_inode_block(&root_inode);
            let payload = encode_inline_dentries_payload(&child_entries_for_dir);
            let off = super::inode::I_ADDR_OFFSET + 4;
            let n = payload.len().min(blk.len() - off - 8); // leave footer alone
            blk[off..off + n].copy_from_slice(&payload[..n]);
            // Re-stamp the CRC32 footer.
            let crc = crate::fs::f2fs::constants::f2fs_crc32(
                &blk[..super::constants::F2FS_BLK_CSUM_OFFSET],
            );
            blk[super::constants::F2FS_BLK_CSUM_OFFSET..super::constants::F2FS_BLK_CSUM_OFFSET + 4]
                .copy_from_slice(&crc.to_le_bytes());
            dev.write_at(root_phys_inode as u64 * bs, &blk).unwrap();
        } else {
            let blk = encode_inode_block(&root_inode);
            dev.write_at(root_phys_inode as u64 * bs, &blk).unwrap();
        }
        nat_entries.push(NatJournalEntry {
            nid: root_ino,
            ino: root_ino,
            block_addr: root_phys_inode,
            version: 0,
        });

        // ---- checkpoint pack #0 ----
        let cp = Checkpoint {
            version: 1,
            user_block_count: layout.blocks,
            valid_block_count: (next_main_blk - main_blkaddr) as u64,
            rsvd_segment_count: 0,
            overprov_segment_count: 0,
            flags: 0,
            cp_pack_start_sum: 1, // summary right after head
            cp_pack_total_block_count: 2,
            cp_payload: 0,
            head_blkaddr: cp_blkaddr,
            nat_ver_bitmap_bytesize: 64,
            sit_ver_bitmap_bytesize: 64,
            cur_nat_pack: 0,
            cur_sit_pack: 0,
            nat_bitmap: Vec::new(),
            nat_journal: Vec::new(),
            cur_node_segno: [0, 1, 2],
            cur_node_blkoff: [0, 0, 0],
            cur_data_segno: [3, 4, 5],
            cur_data_blkoff: [0, 0, 0],
            free_segment_count: 0,
            valid_node_count: 0,
            valid_inode_count: 0,
            next_free_nid: 0,
        };
        let cp_head = encode_cp_head(&cp);
        dev.write_at(cp_blkaddr as u64 * bs, &cp_head).unwrap();
        let cp_sum = encode_nat_journal_block(&nat_entries);
        dev.write_at((cp_blkaddr as u64 + 1) * bs, &cp_sum).unwrap();

        dev
    }

    #[test]
    fn open_and_list_root_with_block_dentries() {
        // A few children with long names, forcing a real dentry block.
        let layout = ImageLayout::default_tiny();
        let mk_regular = |size: u64, payload: &[u8]| -> (F2fsInode, Option<Vec<u8>>) {
            let mut ino = F2fsInode {
                mode: S_IFREG | 0o644,
                size,
                uid: 0,
                gid: 0,
                links: 1,
                atime: 0,
                ctime: 0,
                mtime: 0,
                blocks: 1,
                generation: 0,
                flags: 0,
                inline_flags: 0,
                i_addr: [0; super::constants::ADDRS_PER_INODE],
                i_nid: [0; super::constants::NIDS_PER_INODE],
                ..F2fsInode::default()
            };
            if size as usize <= 3000 && !payload.is_empty() {
                ino.inline_flags |= F2FS_INLINE_DATA;
            }
            (ino, Some(payload.to_vec()))
        };

        let (a_ino, a_body) = mk_regular(11, b"hello world");
        let (b_ino, b_body) = mk_regular(0, b"");
        let entries = vec![
            ("longish_filename_a.txt".to_string(), a_ino, a_body),
            ("b".to_string(), b_ino, b_body),
        ];
        let mut dev = build_image(&layout, &entries);
        let mut f = F2fs::open(&mut dev).unwrap();
        assert_eq!(f.volume_name(), "test");
        let list = f.list_path(&mut dev, "/").unwrap();
        let names: Vec<_> = list.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"longish_filename_a.txt"));
        assert!(names.contains(&"b"));
        let a = list
            .iter()
            .find(|e| e.name == "longish_filename_a.txt")
            .unwrap();
        assert_eq!(a.kind, EntryKind::Regular);
    }

    #[test]
    fn inline_data_round_trips() {
        let layout = ImageLayout::default_tiny();
        let payload = b"hello inline F2FS!";
        let mut ino = F2fsInode {
            mode: S_IFREG | 0o644,
            size: payload.len() as u64,
            uid: 0,
            gid: 0,
            links: 1,
            atime: 0,
            ctime: 0,
            mtime: 0,
            blocks: 0,
            generation: 0,
            flags: 0,
            inline_flags: F2FS_INLINE_DATA,
            i_addr: [0; super::constants::ADDRS_PER_INODE],
            i_nid: [0; super::constants::NIDS_PER_INODE],
            ..F2fsInode::default()
        };
        // Write the literal bytes into the inline payload region of i_addr.
        // F2FS lays out inline data starting at `i_addr[DEF_INLINE_RESERVED_SIZE]`
        // (= i_addr[1]); slot 0 is reserved (matches `inline_data_addr` in
        // fsck.f2fs).
        let bytes_as_words = payload;
        for (i, b) in bytes_as_words.iter().enumerate() {
            let slot = (i / 4) + 1;
            let off = i % 4;
            let mut bs4 = ino.i_addr[slot].to_le_bytes();
            bs4[off] = *b;
            ino.i_addr[slot] = u32::from_le_bytes(bs4);
        }

        let entries = vec![("hi.txt".to_string(), ino, Some(payload.to_vec()))];
        let mut dev = build_image(&layout, &entries);
        let mut f = F2fs::open(&mut dev).unwrap();
        let mut r = f.open_file_reader(&mut dev, "/hi.txt").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn streaming_read_walks_direct_pointers() {
        // Build a file > 1 block so we exercise the i_addr path.
        let layout = ImageLayout::default_tiny();
        let block_size = F2FS_BLKSIZE;
        let payload: Vec<u8> = (0..(block_size * 3))
            .map(|i| (i as u8).wrapping_mul(31))
            .collect();
        let ino = F2fsInode {
            mode: S_IFREG | 0o644,
            size: payload.len() as u64,
            uid: 0,
            gid: 0,
            links: 1,
            atime: 0,
            ctime: 0,
            mtime: 0,
            blocks: 3,
            generation: 0,
            flags: 0,
            inline_flags: 0,
            i_addr: [0; super::constants::ADDRS_PER_INODE],
            i_nid: [0; super::constants::NIDS_PER_INODE],
            ..F2fsInode::default()
        };
        let entries = vec![("big.bin".to_string(), ino, Some(payload.clone()))];
        let mut dev = build_image(&layout, &entries);
        let mut f = F2fs::open(&mut dev).unwrap();
        let mut r = f.open_file_reader(&mut dev, "/big.bin").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), payload.len());
        assert_eq!(out, payload);
    }

    #[test]
    fn rejects_invalid_checkpoint_crc() {
        let layout = ImageLayout::default_tiny();
        let entries: Vec<(String, F2fsInode, Option<Vec<u8>>)> = vec![];
        let mut dev = build_image(&layout, &entries);
        // Corrupt the CP head CRC by flipping the first byte.
        let cp_blk = 2u64; // matches build_image layout (sb_blocks=2)
        let mut byte = [0u8; 1];
        dev.read_at(cp_blk * F2FS_BLKSIZE as u64, &mut byte)
            .unwrap();
        byte[0] ^= 0xFF;
        dev.write_at(cp_blk * F2FS_BLKSIZE as u64, &byte).unwrap();
        // Re-stamp the second CP pack (segment-1) the same way.
        dev.read_at(
            (cp_blk + layout.blocks_per_seg as u64) * F2FS_BLKSIZE as u64,
            &mut byte,
        )
        .unwrap();
        byte[0] ^= 0xFF;
        dev.write_at(
            (cp_blk + layout.blocks_per_seg as u64) * F2FS_BLKSIZE as u64,
            &byte,
        )
        .unwrap();
        // Now both packs have the wrong CRC.
        let err = F2fs::open(&mut dev).err().expect("should fail");
        assert!(matches!(err, crate::Error::InvalidImage(_)));
    }

    #[test]
    fn picks_higher_version_cp_when_both_valid() {
        let layout = ImageLayout::default_tiny();
        let entries: Vec<(String, F2fsInode, Option<Vec<u8>>)> = vec![];
        let mut dev = build_image(&layout, &entries);
        // Build a second CP head with version=2 and write it into the
        // second pack location (cp_blkaddr + blocks_per_seg).
        let cp_blk = 2u32;
        let cp2 = Checkpoint {
            version: 99,
            user_block_count: 0,
            valid_block_count: 0,
            rsvd_segment_count: 0,
            overprov_segment_count: 0,
            flags: 0,
            cp_pack_start_sum: 1,
            cp_pack_total_block_count: 2,
            cp_payload: 0,
            head_blkaddr: cp_blk + layout.blocks_per_seg,
            nat_ver_bitmap_bytesize: 0,
            sit_ver_bitmap_bytesize: 0,
            cur_nat_pack: 1,
            cur_sit_pack: 1,
            nat_bitmap: Vec::new(),
            nat_journal: Vec::new(),
            cur_node_segno: [0, 1, 2],
            cur_node_blkoff: [0, 0, 0],
            cur_data_segno: [3, 4, 5],
            cur_data_blkoff: [0, 0, 0],
            free_segment_count: 0,
            valid_node_count: 0,
            valid_inode_count: 0,
            next_free_nid: 0,
        };
        let buf = encode_cp_head(&cp2);
        let addr = (cp_blk + layout.blocks_per_seg) as u64 * F2FS_BLKSIZE as u64;
        dev.write_at(addr, &buf).unwrap();
        // Also write a (small / empty) NAT journal so the loader has something to read.
        let sum = encode_nat_journal_block(&[]);
        dev.write_at(addr + F2FS_BLKSIZE as u64, &sum).unwrap();
        let f = F2fs::open(&mut dev).unwrap();
        assert_eq!(f.checkpoint().version, 99);
        assert_eq!(f.checkpoint().cur_nat_pack, 1);
    }

    #[test]
    fn probe_detects_primary_copy() {
        let mut dev = MemoryBackend::new(64 * 1024);
        // Just enough to set magic at primary.
        dev.write_at(SB_OFFSET_PRIMARY, &F2FS_MAGIC.to_le_bytes())
            .unwrap();
        assert!(probe(&mut dev).unwrap());
    }

    #[test]
    fn probe_detects_backup_copy() {
        let mut dev = MemoryBackend::new(64 * 1024);
        dev.write_at(SB_OFFSET_BACKUP, &F2FS_MAGIC.to_le_bytes())
            .unwrap();
        assert!(probe(&mut dev).unwrap());
    }

    #[test]
    fn open_reports_geometry() {
        let layout = ImageLayout::default_tiny();
        let entries: Vec<(String, F2fsInode, Option<Vec<u8>>)> = vec![];
        let mut dev = build_image(&layout, &entries);
        let f = F2fs::open(&mut dev).unwrap();
        assert_eq!(f.block_size(), 4096);
        assert_eq!(f.volume_name(), "test");
        assert_eq!(f.total_bytes(), layout.blocks * 4096);
    }

    /// Silence the warning that NR_DENTRY_IN_BLOCK is unused in tests.
    #[test]
    fn nr_dentry_in_block_is_214() {
        assert_eq!(NR_DENTRY_IN_BLOCK, 214);
    }

    // Silence unused-helper warning when `encode_nat_entry` is not used
    // in the tiny path (we go through the journal).
    #[test]
    fn _exercise_encode_nat_entry() {
        let mut page = vec![0u8; F2FS_BLKSIZE];
        encode_nat_entry(&mut page, 0, 1, 3, 100);
        assert_eq!(page[0], 1);
    }

    #[test]
    fn inline_dentry_path_lists_short_names() {
        let layout = ImageLayout::default_tiny();
        let ino = F2fsInode {
            mode: S_IFREG | 0o644,
            size: 0,
            uid: 0,
            gid: 0,
            links: 1,
            atime: 0,
            ctime: 0,
            mtime: 0,
            blocks: 0,
            generation: 0,
            flags: 0,
            inline_flags: 0,
            i_addr: [0; ADDRS_PER_INODE],
            i_nid: [0; super::constants::NIDS_PER_INODE],
            ..F2fsInode::default()
        };
        let entries = vec![
            ("a".to_string(), ino.clone(), None),
            ("bb".to_string(), ino.clone(), None),
        ];
        let mut dev = build_image(&layout, &entries);
        let mut f = F2fs::open(&mut dev).unwrap();
        let list = f.list_path(&mut dev, "/").unwrap();
        let names: Vec<_> = list.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"a"));
        assert!(names.contains(&"bb"));
        for e in &list {
            assert_eq!(e.kind, EntryKind::Regular);
        }
    }

    #[test]
    fn open_file_reader_rejects_directory() {
        let layout = ImageLayout::default_tiny();
        let entries: Vec<(String, F2fsInode, Option<Vec<u8>>)> = vec![];
        let mut dev = build_image(&layout, &entries);
        let mut f = F2fs::open(&mut dev).unwrap();
        let err = f.open_file_reader(&mut dev, "/").err().unwrap();
        assert!(matches!(err, crate::Error::InvalidArgument(_)));
    }

    #[test]
    fn list_path_missing_returns_error() {
        let layout = ImageLayout::default_tiny();
        let entries: Vec<(String, F2fsInode, Option<Vec<u8>>)> = vec![];
        let mut dev = build_image(&layout, &entries);
        let mut f = F2fs::open(&mut dev).unwrap();
        let err = f.list_path(&mut dev, "/nope").err().unwrap();
        assert!(matches!(err, crate::Error::InvalidArgument(_)));
    }

    /// Exercise a file extending past the in-inode 923-pointer region
    /// into a direct-node block referenced by `i_nid[0]`.
    #[test]
    fn streaming_read_walks_direct_node_indirection() {
        let bs = F2FS_BLKSIZE as u64;
        let total_blocks: u64 = 2048;
        let mut dev = MemoryBackend::new(total_blocks * bs);

        let cp_blkaddr: u32 = 2;
        let blocks_per_seg: u32 = 4;
        let sit_blkaddr = cp_blkaddr + 2 * blocks_per_seg;
        let nat_blkaddr = sit_blkaddr + blocks_per_seg;
        let ssa_blkaddr = nat_blkaddr + 2 * blocks_per_seg;
        let main_blkaddr = ssa_blkaddr + blocks_per_seg;

        // ---- superblock ----
        let mut sb_buf = vec![0u8; 0x400];
        sb_buf[0..4].copy_from_slice(&F2FS_MAGIC.to_le_bytes());
        sb_buf[4..6].copy_from_slice(&1u16.to_le_bytes());
        sb_buf[8..12].copy_from_slice(&9u32.to_le_bytes());
        sb_buf[0x10..0x14].copy_from_slice(&12u32.to_le_bytes());
        let log_bps = blocks_per_seg.trailing_zeros();
        sb_buf[0x14..0x18].copy_from_slice(&log_bps.to_le_bytes());
        sb_buf[0x18..0x1C].copy_from_slice(&1u32.to_le_bytes());
        sb_buf[0x1C..0x20].copy_from_slice(&1u32.to_le_bytes());
        sb_buf[0x24..0x2C].copy_from_slice(&total_blocks.to_le_bytes());
        sb_buf[0x30..0x34].copy_from_slice(&((total_blocks as u32) / blocks_per_seg).to_le_bytes());
        sb_buf[0x34..0x38].copy_from_slice(&2u32.to_le_bytes());
        sb_buf[0x38..0x3C].copy_from_slice(&1u32.to_le_bytes());
        sb_buf[0x3C..0x40].copy_from_slice(&2u32.to_le_bytes());
        sb_buf[0x40..0x44].copy_from_slice(&1u32.to_le_bytes());
        sb_buf[0x44..0x48].copy_from_slice(
            &((total_blocks as u32 - main_blkaddr) / blocks_per_seg).to_le_bytes(),
        );
        sb_buf[0x4C..0x50].copy_from_slice(&cp_blkaddr.to_le_bytes());
        sb_buf[0x50..0x54].copy_from_slice(&sit_blkaddr.to_le_bytes());
        sb_buf[0x54..0x58].copy_from_slice(&nat_blkaddr.to_le_bytes());
        sb_buf[0x58..0x5C].copy_from_slice(&ssa_blkaddr.to_le_bytes());
        sb_buf[0x5C..0x60].copy_from_slice(&main_blkaddr.to_le_bytes());
        sb_buf[0x60..0x64].copy_from_slice(&3u32.to_le_bytes());
        sb_buf[0x64..0x68].copy_from_slice(&1u32.to_le_bytes());
        sb_buf[0x68..0x6C].copy_from_slice(&2u32.to_le_bytes());
        dev.write_at(SB_OFFSET_PRIMARY, &sb_buf).unwrap();
        dev.write_at(SB_OFFSET_BACKUP, &sb_buf).unwrap();

        let mut next = main_blkaddr;
        let mut alloc = || {
            let b = next;
            next += 1;
            b
        };

        // File: ADDRS_PER_INODE + 3 blocks of pseudo-random data.
        let n_blocks = ADDRS_PER_INODE + 3;
        let payload: Vec<u8> = (0..(n_blocks * F2FS_BLKSIZE))
            .map(|i| (i as u8).wrapping_mul(7))
            .collect();
        let mut data_blocks = Vec::with_capacity(n_blocks);
        for _ in 0..n_blocks {
            data_blocks.push(alloc());
        }
        for (i, &b) in data_blocks.iter().enumerate() {
            let s = i * F2FS_BLKSIZE;
            let e = ((i + 1) * F2FS_BLKSIZE).min(payload.len());
            let mut blk = vec![0u8; F2FS_BLKSIZE];
            blk[..e - s].copy_from_slice(&payload[s..e]);
            dev.write_at(b as u64 * bs, &blk).unwrap();
        }
        // Direct node block.
        let mut dnode_ptrs = vec![0u32; ADDRS_PER_BLOCK];
        dnode_ptrs[0] = data_blocks[ADDRS_PER_INODE];
        dnode_ptrs[1] = data_blocks[ADDRS_PER_INODE + 1];
        dnode_ptrs[2] = data_blocks[ADDRS_PER_INODE + 2];
        let dnode_blk = alloc();
        dev.write_at(dnode_blk as u64 * bs, &encode_direct_node(&dnode_ptrs))
            .unwrap();

        // File inode.
        let mut file_inode = F2fsInode {
            mode: S_IFREG | 0o644,
            size: (n_blocks * F2FS_BLKSIZE) as u64,
            uid: 0,
            gid: 0,
            links: 1,
            atime: 0,
            ctime: 0,
            mtime: 0,
            blocks: n_blocks as u64,
            generation: 0,
            flags: 0,
            inline_flags: 0,
            i_addr: [0; ADDRS_PER_INODE],
            i_nid: [0; super::constants::NIDS_PER_INODE],
            ..F2fsInode::default()
        };
        file_inode.i_addr[..ADDRS_PER_INODE].copy_from_slice(&data_blocks[..ADDRS_PER_INODE]);
        file_inode.i_nid[super::constants::NID_DIRECT_1] = 200;
        let file_inode_blk = alloc();
        dev.write_at(file_inode_blk as u64 * bs, &encode_inode_block(&file_inode))
            .unwrap();

        // Root inode with inline-dentry holding "big.bin".
        let root_inode = F2fsInode {
            mode: S_IFDIR | 0o755,
            size: F2FS_BLKSIZE as u64,
            uid: 0,
            gid: 0,
            links: 2,
            atime: 0,
            ctime: 0,
            mtime: 0,
            blocks: 0,
            generation: 0,
            flags: 0,
            inline_flags: F2FS_INLINE_DENTRY,
            i_addr: [0; ADDRS_PER_INODE],
            i_nid: [0; super::constants::NIDS_PER_INODE],
            ..F2fsInode::default()
        };
        let root_inode_blk = alloc();
        let root_entries = vec![RawDentry {
            hash: 0,
            ino: 100,
            file_type: F2FS_FT_REG_FILE,
            name: b"big.bin".to_vec(),
        }];
        let mut blk = encode_inode_block(&root_inode);
        let payload_buf = encode_inline_dentries_payload(&root_entries);
        let off = super::inode::I_ADDR_OFFSET + 4;
        let n = payload_buf.len().min(blk.len() - off - 8);
        blk[off..off + n].copy_from_slice(&payload_buf[..n]);
        let crc =
            crate::fs::f2fs::constants::f2fs_crc32(&blk[..super::constants::F2FS_BLK_CSUM_OFFSET]);
        blk[super::constants::F2FS_BLK_CSUM_OFFSET..super::constants::F2FS_BLK_CSUM_OFFSET + 4]
            .copy_from_slice(&crc.to_le_bytes());
        dev.write_at(root_inode_blk as u64 * bs, &blk).unwrap();

        // Checkpoint + NAT journal (3 entries: root inode, file inode, direct node).
        let nat_entries = vec![
            NatJournalEntry {
                nid: 3,
                ino: 3,
                block_addr: root_inode_blk,
                version: 0,
            },
            NatJournalEntry {
                nid: 100,
                ino: 100,
                block_addr: file_inode_blk,
                version: 0,
            },
            NatJournalEntry {
                nid: 200,
                ino: 100,
                block_addr: dnode_blk,
                version: 0,
            },
        ];
        let cp = Checkpoint {
            version: 1,
            user_block_count: total_blocks,
            valid_block_count: (next - main_blkaddr) as u64,
            rsvd_segment_count: 0,
            overprov_segment_count: 0,
            flags: 0,
            cp_pack_start_sum: 1,
            cp_pack_total_block_count: 2,
            cp_payload: 0,
            head_blkaddr: cp_blkaddr,
            nat_ver_bitmap_bytesize: 64,
            sit_ver_bitmap_bytesize: 64,
            cur_nat_pack: 0,
            cur_sit_pack: 0,
            nat_bitmap: Vec::new(),
            nat_journal: Vec::new(),
            cur_node_segno: [0, 1, 2],
            cur_node_blkoff: [0, 0, 0],
            cur_data_segno: [3, 4, 5],
            cur_data_blkoff: [0, 0, 0],
            free_segment_count: 0,
            valid_node_count: 0,
            valid_inode_count: 0,
            next_free_nid: 0,
        };
        dev.write_at(cp_blkaddr as u64 * bs, &encode_cp_head(&cp))
            .unwrap();
        dev.write_at(
            (cp_blkaddr as u64 + 1) * bs,
            &encode_nat_journal_block(&nat_entries),
        )
        .unwrap();

        // Walk the live API.
        let mut f = F2fs::open(&mut dev).unwrap();
        let list = f.list_path(&mut dev, "/").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "big.bin");

        let mut r = f.open_file_reader(&mut dev, "/big.bin").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), payload.len());
        assert_eq!(out, payload);
    }

    /// `encode_indirect_node` is exercised by the indirect-node smoke
    /// test: build a block that decodes back to the same nids.
    #[test]
    fn indirect_node_roundtrip() {
        let nids = vec![10u32, 11, 12, 13];
        let blk = encode_indirect_node(&nids);
        let got = super::inode::decode_indirect_node(&blk).unwrap();
        assert_eq!(got[..4], nids[..]);
        assert_eq!(got.len(), super::constants::NIDS_PER_BLOCK);
    }

    // -------- Writer round-trip tests --------

    /// Build a small device, format it, and re-open. The empty root must
    /// list cleanly.
    #[test]
    fn format_creates_readable_empty_root() {
        // 1 MiB device (256 × 4 KiB blocks). Plenty of room for a tiny
        // log2(blocks_per_seg)=2 layout (4 blocks/segment).
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            volume_label: "fstool".into(),
            ..super::FormatOpts::default()
        };
        let _fs = F2fs::format(&mut dev, &opts).unwrap();
        let mut fs = F2fs::open(&mut dev).unwrap();
        let list = fs.list_path(&mut dev, "/").unwrap();
        assert!(list.is_empty());
        assert_eq!(fs.volume_name(), "fstool");
    }

    /// Create a tiny file (inline path) and read it back through the
    /// read driver.
    #[test]
    fn format_then_create_file_inline() {
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        let payload = b"hello fresh f2fs writer";
        let src = crate::fs::FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(payload.to_vec())),
            len: payload.len() as u64,
        };
        fs.create_file(
            &mut dev,
            std::path::Path::new("/hello.txt"),
            src,
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();
        // Reopen and confirm.
        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let list = fs2.list_path(&mut dev, "/").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "hello.txt");
        let mut r = fs2.open_file_reader(&mut dev, "/hello.txt").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);
    }

    /// Create a file big enough to spill out of the inline area.
    #[test]
    fn format_then_create_file_block() {
        let mut dev = MemoryBackend::new(2 * 1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        // Payload size: 3 blocks worth of data (> MAX_INLINE_DATA).
        let payload: Vec<u8> = (0..(F2FS_BLKSIZE * 3))
            .map(|i| (i as u8).wrapping_mul(13))
            .collect();
        let src = crate::fs::FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(payload.clone())),
            len: payload.len() as u64,
        };
        fs.create_file(
            &mut dev,
            std::path::Path::new("/big.bin"),
            src,
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();
        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let mut r = fs2.open_file_reader(&mut dev, "/big.bin").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), payload.len());
        assert_eq!(out, payload);
    }

    /// Directory creation: mkdir, then file inside, then list both.
    #[test]
    fn format_then_create_dir_and_child() {
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        fs.create_dir(
            &mut dev,
            std::path::Path::new("/etc"),
            crate::fs::FileMeta::with_mode(0o755),
        )
        .unwrap();
        let src = crate::fs::FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(b"x=1".to_vec())),
            len: 3,
        };
        fs.create_file(
            &mut dev,
            std::path::Path::new("/etc/config"),
            src,
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let root_list = fs2.list_path(&mut dev, "/").unwrap();
        assert!(root_list.iter().any(|e| e.name == "etc"));
        let etc = root_list.iter().find(|e| e.name == "etc").unwrap();
        assert_eq!(etc.kind, EntryKind::Dir);
        let etc_list = fs2.list_path(&mut dev, "/etc").unwrap();
        assert_eq!(etc_list.len(), 1);
        assert_eq!(etc_list[0].name, "config");
        let mut r = fs2.open_file_reader(&mut dev, "/etc/config").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"x=1");
    }

    /// Symlink creation + read-back via the dentry's file-type byte.
    #[test]
    fn format_then_create_symlink() {
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        fs.create_symlink(
            &mut dev,
            std::path::Path::new("/link"),
            std::path::Path::new("./target"),
            crate::fs::FileMeta::with_mode(0o777),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let list = fs2.list_path(&mut dev, "/").unwrap();
        let link = list.iter().find(|e| e.name == "link").unwrap();
        assert_eq!(link.kind, EntryKind::Symlink);
    }

    /// Remove a file and check it's gone after re-open.
    #[test]
    fn format_then_remove_file() {
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        let src = crate::fs::FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(b"tmp".to_vec())),
            len: 3,
        };
        fs.create_file(
            &mut dev,
            std::path::Path::new("/scratch"),
            src,
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        fs.remove(&mut dev, std::path::Path::new("/scratch"))
            .unwrap();
        fs.flush(&mut dev).unwrap();

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let list = fs2.list_path(&mut dev, "/").unwrap();
        assert!(list.is_empty());
    }

    /// Read-only handle rejects writes with a helpful message.
    #[test]
    fn read_only_open_rejects_create() {
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let _ = F2fs::format(&mut dev, &opts).unwrap();
        let mut fs_ro = F2fs::open(&mut dev).unwrap();
        let src = crate::fs::FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(b"!".to_vec())),
            len: 1,
        };
        let err = fs_ro
            .create_file(
                &mut dev,
                std::path::Path::new("/x"),
                src,
                crate::fs::FileMeta::default(),
            )
            .err()
            .unwrap();
        assert!(matches!(err, crate::Error::Unsupported(_)));
    }

    /// Many small files force the directory to spill from inline to a
    /// 4 KiB dentry block. Both formats must read back consistently.
    #[test]
    fn dir_spill_to_block_layout() {
        let mut dev = MemoryBackend::new(4 * 1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        // 100 files with 9-byte names → 2 slots per dentry, 200 slots
        // total. That overflows the inline-dentry 182-slot budget and
        // forces a spill to a 4 KiB block-format dentry (214 slots, so
        // 100 × 2 = 200 slots still fits).
        let n_files = 100;
        for i in 0..n_files {
            let name = format!("ab{i:07}"); // 9 bytes (ab + 7 digits)
            let src = crate::fs::FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(vec![b'.'; 1])),
                len: 1,
            };
            fs.create_file(
                &mut dev,
                std::path::Path::new(&format!("/{name}")),
                src,
                crate::fs::FileMeta::default(),
            )
            .unwrap();
        }
        fs.flush(&mut dev).unwrap();
        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let list = fs2.list_path(&mut dev, "/").unwrap();
        assert_eq!(list.len(), n_files);
        for entry in &list {
            assert_eq!(entry.kind, EntryKind::Regular);
        }
    }

    /// A file that overflows the in-inode 923 direct pointers must
    /// allocate at least one direct-node block.
    #[test]
    fn writer_overflows_into_direct_node() {
        use super::constants::ADDRS_PER_INODE;
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        // ADDRS_PER_INODE + 5 blocks of pseudo-random data.
        let n_blocks = ADDRS_PER_INODE + 5;
        let payload: Vec<u8> = (0..(n_blocks * F2FS_BLKSIZE))
            .map(|i| (i as u8).wrapping_mul(17))
            .collect();
        let src = crate::fs::FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(payload.clone())),
            len: payload.len() as u64,
        };
        fs.create_file(
            &mut dev,
            std::path::Path::new("/huge.bin"),
            src,
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let mut r = fs2.open_file_reader(&mut dev, "/huge.bin").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), payload.len());
        assert_eq!(out, payload);
    }

    /// Hard link: a second name in the same directory pointing at the same
    /// inode. Both paths read back identical bytes, and `i_links == 2`.
    #[test]
    fn hardlink_two_names_same_inode() {
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        let payload = b"hard-linked payload";
        let src = crate::fs::FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(payload.to_vec())),
            len: payload.len() as u64,
        };
        let src_nid = fs
            .create_file(
                &mut dev,
                std::path::Path::new("/a.txt"),
                src,
                crate::fs::FileMeta::default(),
            )
            .unwrap();
        let dst_nid = fs
            .create_hardlink(
                &mut dev,
                std::path::Path::new("/a.txt"),
                std::path::Path::new("/b.txt"),
            )
            .unwrap();
        assert_eq!(src_nid, dst_nid, "hardlinks share their nid");
        fs.flush(&mut dev).unwrap();

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let list = fs2.list_path(&mut dev, "/").unwrap();
        let names: Vec<_> = list.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"a.txt"));
        assert!(names.contains(&"b.txt"));
        // Both dentries point at the same inode.
        let a = list.iter().find(|e| e.name == "a.txt").unwrap();
        let b = list.iter().find(|e| e.name == "b.txt").unwrap();
        assert_eq!(a.inode, b.inode);

        // Bytes match through either path.
        for name in &["/a.txt", "/b.txt"] {
            let mut r = fs2.open_file_reader(&mut dev, name).unwrap();
            let mut out = Vec::new();
            r.read_to_end(&mut out).unwrap();
            assert_eq!(out, payload);
        }
        // i_links == 2 on the shared inode.
        let (_, ino) = fs2.read_inode(&mut dev, a.inode).unwrap();
        assert_eq!(ino.links, 2);
    }

    /// Removing one name of a hard-linked file keeps the inode (and its
    /// data) alive for the surviving name, and unlinking a plain file
    /// must not touch the parent's link count — only `rmdir` does, for
    /// the vanished ".." back-pointer (kernel `f2fs_rmdir`).
    #[test]
    fn remove_respects_link_counts() {
        use crate::fs::Filesystem as _;
        let mut dev = MemoryBackend::new(2 * 1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        let payload = b"two names, one inode";
        fs.create_file(
            &mut dev,
            std::path::Path::new("/a.txt"),
            crate::fs::FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(payload.to_vec())),
                len: payload.len() as u64,
            },
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        fs.create_hardlink(
            &mut dev,
            std::path::Path::new("/a.txt"),
            std::path::Path::new("/b.txt"),
        )
        .unwrap();
        for d in ["/d", "/e"] {
            fs.create_dir(
                &mut dev,
                std::path::Path::new(d),
                crate::fs::FileMeta::default(),
            )
            .unwrap();
        }
        // Root links: 2 ("." + "..") + one per child directory = 4.
        fs.remove(&mut dev, std::path::Path::new("/a.txt")).unwrap();
        fs.remove(&mut dev, std::path::Path::new("/e")).unwrap();
        fs.flush(&mut dev).unwrap();

        let mut ro = F2fs::open(&mut dev).unwrap();
        let names: Vec<String> = ro
            .list_path(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(!names.contains(&"a.txt".to_string()));
        assert!(!names.contains(&"e".to_string()));
        assert!(names.contains(&"b.txt".to_string()));
        // The surviving name still reads the payload back, and the inode
        // is down to a single link.
        let mut got = Vec::new();
        {
            let mut r = ro.open_file_reader(&mut dev, "/b.txt").unwrap();
            r.read_to_end(&mut got).unwrap();
        }
        assert_eq!(got, payload);
        assert_eq!(
            ro.getattr(&mut dev, std::path::Path::new("/b.txt"))
                .unwrap()
                .nlink,
            1
        );
        // 4 - 1 for the removed directory; unlinking a.txt changed nothing.
        assert_eq!(
            ro.getattr(&mut dev, std::path::Path::new("/"))
                .unwrap()
                .nlink,
            3
        );
    }

    /// Device nodes keep their dev_t where `__get_inode_rdev()` looks for
    /// it — `i_addr[0]` for an 8+8 number, `i_addr[1]` for a wide one —
    /// and never claim inline data, which the kernel only allows on
    /// regular files.
    #[test]
    fn device_nodes_encode_rdev_in_i_addr() {
        use crate::fs::Filesystem as _;
        let mut dev = MemoryBackend::new(2 * 1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        // /dev/null (1,3) fits the old encoding; (259, 1048575) does not.
        let cases: [(&str, crate::fs::DeviceKind, u32, u32); 4] = [
            ("/null", crate::fs::DeviceKind::Char, 1, 3),
            ("/sda", crate::fs::DeviceKind::Block, 8, 0),
            ("/wide", crate::fs::DeviceKind::Char, 259, 1_048_575),
            ("/minor-wide", crate::fs::DeviceKind::Block, 7, 300),
        ];
        for (path, kind, major, minor) in cases {
            fs.create_device(
                &mut dev,
                std::path::Path::new(path),
                kind,
                major,
                minor,
                crate::fs::FileMeta::default(),
            )
            .unwrap();
        }
        fs.create_device(
            &mut dev,
            std::path::Path::new("/pipe"),
            crate::fs::DeviceKind::Fifo,
            0,
            0,
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        let mut ro = F2fs::open(&mut dev).unwrap();
        for (path, _kind, major, minor) in cases {
            let a = ro.getattr(&mut dev, std::path::Path::new(path)).unwrap();
            // Linux packed dev_t, the encoding `FileAttrs::rdev` carries.
            let want = (minor & 0xFF) | (major << 8) | ((minor & !0xFF) << 12);
            assert_eq!(a.rdev, want, "rdev for {path}");
            let ino = ro.resolve_path(&mut dev, path).unwrap();
            let (_, raw) = ro.read_inode(&mut dev, ino).unwrap();
            // The narrow cases use i_addr[0]; the wide ones leave it zero
            // so __get_inode_rdev() falls through to i_addr[1].
            let narrow = major < 256 && minor < 256;
            assert_eq!(raw.i_addr[0] != 0, narrow, "slot choice for {path}");
            assert_eq!(
                raw.inline_flags & (F2FS_INLINE_DATA | F2FS_DATA_EXIST),
                0,
                "{path} must not claim inline data"
            );
        }
        let pipe = ro.getattr(&mut dev, std::path::Path::new("/pipe")).unwrap();
        assert_eq!(pipe.kind, crate::fs::EntryKind::Fifo);
        assert_eq!(pipe.rdev, 0);
    }

    /// `cp_payload` lives at 0x680, after the volume name and the
    /// extension list. It used to be read and written at 0x3F8, which is
    /// inside `volume_name[512]` — a label longer than 446 characters
    /// therefore turned into a nonzero `cp_payload` on reopen.
    #[test]
    fn cp_payload_is_not_inside_the_volume_name() {
        let mut dev = MemoryBackend::new(2 * 1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            volume_label: "L".repeat(500),
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        fs.flush(&mut dev).unwrap();
        // The label really does cover the old offset.
        let mut probe = [0u8; 4];
        dev.read_at(SB_OFFSET_PRIMARY + 0x3F8, &mut probe).unwrap();
        assert_eq!(probe, [b'L', 0, b'L', 0]);
        let sb = superblock::load(&mut dev).unwrap();
        assert_eq!(sb.cp_payload, 0);
        assert!(sb.volume_name.starts_with("LLLL"));
        // Reopening is what actually breaks when cp_payload is garbage.
        F2fs::open(&mut dev).unwrap();
    }

    /// Hard-linking a directory is forbidden by POSIX; the writer must say
    /// so explicitly.
    #[test]
    fn hardlink_rejects_directory() {
        let mut dev = MemoryBackend::new(1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        fs.create_dir(
            &mut dev,
            std::path::Path::new("/d"),
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        let err = fs
            .create_hardlink(
                &mut dev,
                std::path::Path::new("/d"),
                std::path::Path::new("/d2"),
            )
            .err()
            .unwrap();
        assert!(matches!(err, crate::Error::InvalidArgument(_)));
    }

    /// Multi-block spill: enough children with long names to overflow a
    /// single 4 KiB dentry block. The reader must walk both blocks.
    #[test]
    fn dir_spills_across_multiple_dentry_blocks() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        // 300 files, each with a 17-byte name → 3 slots per dentry.
        // 300 × 3 = 900 slots > NR_DENTRY_IN_BLOCK (214) → 5 blocks.
        let n = 300usize;
        for i in 0..n {
            let name = format!("file_with_name_{i:03}"); // 17 bytes
            let src = crate::fs::FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(vec![b'.'; 1])),
                len: 1,
            };
            fs.create_file(
                &mut dev,
                std::path::Path::new(&format!("/{name}")),
                src,
                crate::fs::FileMeta::default(),
            )
            .unwrap();
        }
        fs.flush(&mut dev).unwrap();

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let list = fs2.list_path(&mut dev, "/").unwrap();
        assert_eq!(list.len(), n);
        // Confirm we actually went multi-block (size > one block).
        let (_, root) = fs2.read_inode(&mut dev, 3).unwrap();
        assert!(
            root.size > F2FS_BLKSIZE as u64,
            "expected multi-block dentry layout, got size={}",
            root.size
        );
        // Every named entry must round-trip.
        let names: std::collections::HashSet<_> = list.iter().map(|e| e.name.clone()).collect();
        for i in 0..n {
            assert!(names.contains(&format!("file_with_name_{i:03}")));
        }
    }

    #[test]
    fn open_file_ro_random_seek_f2fs() {
        use crate::fs::Filesystem;
        use std::io::{Read, Seek, SeekFrom};

        let mut dev = MemoryBackend::new(2 * 1024 * 1024);
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        // Multi-block file so the read driver walks the pointer tree.
        let data: Vec<u8> = (0..(F2FS_BLKSIZE * 2 + 137))
            .map(|i| (i as u8).wrapping_mul(7))
            .collect();
        fs.create_file(
            &mut dev,
            std::path::Path::new("/ro.bin"),
            crate::fs::FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(data.clone())),
                len: data.len() as u64,
            },
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        // Re-open the on-disk image (no live writer) and exercise the
        // read-only path.
        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let mut h = fs2
            .open_file_ro(&mut dev, std::path::Path::new("/ro.bin"))
            .expect("open_file_ro");
        assert_eq!(h.len(), data.len() as u64);
        assert!(!h.is_empty());

        let off = F2FS_BLKSIZE as u64 + 257;
        h.seek(SeekFrom::Start(off)).unwrap();
        let mut buf = [0u8; 64];
        h.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &data[off as usize..off as usize + 64]);

        h.seek(SeekFrom::Start(11)).unwrap();
        let mut buf2 = [0u8; 32];
        h.read_exact(&mut buf2).unwrap();
        assert_eq!(&buf2[..], &data[11..43]);
    }

    /// Streaming a file past the in-inode pointers costs one read per
    /// data block (the direct node is decoded once per 1018 blocks, not
    /// re-read with its NAT page for every block), and a large read buffer
    /// turns physically contiguous blocks into single reads.
    #[test]
    fn streaming_reads_cache_node_blocks_and_coalesce_runs() {
        use super::constants::ADDRS_PER_INODE;
        use crate::block::test_util::Counting;
        use std::io::Read;

        let mut dev = Counting::new(MemoryBackend::new(16 * 1024 * 1024));
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        let n_blocks = ADDRS_PER_INODE + 1100;
        let payload: Vec<u8> = (0..(n_blocks * F2FS_BLKSIZE - 100))
            .map(|i| (i as u32).wrapping_mul(2_654_435_761).rotate_right(7) as u8)
            .collect();
        fs.create_file(
            &mut dev,
            std::path::Path::new("/huge.bin"),
            crate::fs::FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(payload.clone())),
                len: payload.len() as u64,
            },
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        for (chunk, bound) in [
            // Block at a time: one read per block plus a handful.
            (F2FS_BLKSIZE, n_blocks + 32),
            // 1 MiB at a time: runs are at least a segment (4 blocks) long.
            (1024 * 1024, n_blocks / 3),
        ] {
            dev.reset();
            let mut r = fs2.open_file_reader(&mut dev, "/huge.bin").unwrap();
            let mut out = Vec::with_capacity(payload.len());
            let mut buf = vec![0u8; chunk];
            loop {
                let n = r.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            drop(r);
            assert!(out == payload, "contents differ reading {chunk} at a time");
            assert!(
                dev.reads <= bound,
                "{} reads for {n_blocks} blocks, {chunk} at a time",
                dev.reads
            );
        }
    }

    /// Streaming a file in writes physically contiguous data blocks a run
    /// at a time rather than one device call per 4 KiB block.
    #[test]
    fn streaming_writes_coalesce_contiguous_blocks() {
        use crate::block::test_util::Counting;
        use std::io::Read;

        let mut dev = Counting::new(MemoryBackend::new(8 * 1024 * 1024));
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        let n_blocks = 600usize;
        let payload: Vec<u8> = (0..(n_blocks * F2FS_BLKSIZE - 5))
            .map(|i| (i as u32).wrapping_mul(2_246_822_519).rotate_right(9) as u8)
            .collect();
        dev.reset();
        fs.create_file(
            &mut dev,
            std::path::Path::new("/f.bin"),
            crate::fs::FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(payload.clone())),
                len: payload.len() as u64,
            },
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        assert!(
            dev.writes <= 40,
            "{} writes for {n_blocks} blocks",
            dev.writes
        );
        assert!(dev.written_bytes >= (n_blocks * F2FS_BLKSIZE) as u64);
        fs.flush(&mut dev).unwrap();

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let mut out = Vec::new();
        fs2.open_file_reader(&mut dev, "/f.bin")
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert!(out == payload, "contents differ");
    }

    /// `flush` writes node, NAT, SIT, SSA and checkpoint blocks a
    /// contiguous run at a time rather than one device call per block.
    #[test]
    fn flush_coalesces_metadata_writes() {
        use crate::block::test_util::Counting;
        use std::io::Read;

        let mut dev = Counting::new(MemoryBackend::new(32 * 1024 * 1024));
        let opts = super::FormatOpts {
            log_blocks_per_seg: 6,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        let n = 300usize;
        for i in 0..n {
            fs.create_file(
                &mut dev,
                std::path::Path::new(&format!("/f{i:04}")),
                crate::fs::FileSource::Reader {
                    reader: Box::new(std::io::Cursor::new(format!("body {i}").into_bytes())),
                    len: format!("body {i}").len() as u64,
                },
                crate::fs::FileMeta::default(),
            )
            .unwrap();
        }
        dev.reset();
        fs.flush(&mut dev).unwrap();
        // 301 inode blocks alone were 301 calls before; NAT, SIT, SSA and
        // the two checkpoint packs added more than a hundred on top.
        assert!(
            dev.writes <= 48,
            "{} writes ({} bytes) to flush {n} inodes",
            dev.writes,
            dev.written_bytes
        );
        assert!(dev.written_bytes >= ((n + 1) * F2FS_BLKSIZE) as u64);

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        assert_eq!(fs2.list_path(&mut dev, "/").unwrap().len(), n);
        for i in [0, 1, n / 2, n - 1] {
            let mut out = Vec::new();
            fs2.open_file_reader(&mut dev, &format!("/f{i:04}"))
                .unwrap()
                .read_to_end(&mut out)
                .unwrap();
            assert_eq!(out, format!("body {i}").into_bytes());
        }
    }

    /// Path lookups read only the hash buckets a name can live in, not the
    /// whole directory.
    #[test]
    fn lookups_read_only_the_hash_bucket() {
        use crate::block::test_util::Counting;

        let mut dev = Counting::new(MemoryBackend::new(16 * 1024 * 1024));
        let opts = super::FormatOpts {
            log_blocks_per_seg: 2,
            ..super::FormatOpts::default()
        };
        let mut fs = F2fs::format(&mut dev, &opts).unwrap();
        fs.create_dir(
            &mut dev,
            std::path::Path::new("/d"),
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        let n = 1200usize;
        for i in 0..n {
            fs.create_file(
                &mut dev,
                std::path::Path::new(&format!("/d/entry_{i:05}")),
                crate::fs::FileSource::Reader {
                    reader: Box::new(std::io::Cursor::new(vec![b'.'; 1])),
                    len: 1,
                },
                crate::fs::FileMeta::default(),
            )
            .unwrap();
        }
        fs.flush(&mut dev).unwrap();

        let mut fs2 = F2fs::open(&mut dev).unwrap();
        let dir = fs2.resolve_path(&mut dev, "/d").unwrap();
        let (raw, inode) = fs2.read_inode(&mut dev, dir).unwrap();
        let depth = u32::from_le_bytes(raw[0x48..0x4C].try_into().unwrap()) as usize;
        let dir_blocks = inode.size as usize / F2FS_BLKSIZE;
        assert!(
            depth >= 2,
            "expected a multi-level directory, depth {depth}"
        );

        let mut found = std::collections::HashSet::new();
        dev.reset();
        for i in 0..n {
            found.insert(
                fs2.resolve_path(&mut dev, &format!("/d/entry_{i:05}"))
                    .unwrap(),
            );
        }
        assert_eq!(found.len(), n, "every name resolves to its own inode");
        // Per lookup: the root and `/d` inodes (NAT page + inode block
        // each, at most), then at most two blocks per hash level.
        let per_lookup = 2 * 2 + 1 + 2 * depth;
        assert!(
            dev.reads <= n * per_lookup,
            "{} reads for {n} lookups (depth {depth}, {dir_blocks} blocks)",
            dev.reads
        );
        assert!(fs2.resolve_path(&mut dev, "/d/absent").is_err());
        assert_eq!(fs2.list_path(&mut dev, "/d").unwrap().len(), n);
    }
}
