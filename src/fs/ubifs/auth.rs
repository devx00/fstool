//! Hashing for authenticated UBIFS (`fs/ubifs/auth.c`).
//!
//! An authenticated file system stores, next to every index branch, the
//! hash of the node the branch points to; the master node holds the hash
//! of the root index node, and an HMAC keyed with the authentication key
//! covers the master node and the superblock. Journal nodes, which the
//! index does not cover yet, are followed by authentication nodes that
//! carry an HMAC of the running hash of the journal.

use super::{invalid, node};
use crate::{Error, Result};
use purecrypto::hash::{Digest, Hmac, Sha1, Sha224, Sha256, Sha384, Sha512};

/// The message whose HMAC in the superblock tells whether a key is right.
const WELL_KNOWN_MESSAGE: &[u8] = b"UBIFS";

/// The hash algorithms a kernel can be asked to authenticate UBIFS with
/// that fit the 64-byte hash fields.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Algo {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

/// Run `$body` with `$D` bound to the digest type of `$algo`.
macro_rules! with_digest {
    ($algo:expr, $D:ident => $body:expr) => {
        match $algo {
            Algo::Sha1 => {
                type $D = Sha1;
                $body
            }
            Algo::Sha224 => {
                type $D = Sha224;
                $body
            }
            Algo::Sha256 => {
                type $D = Sha256;
                $body
            }
            Algo::Sha384 => {
                type $D = Sha384;
                $body
            }
            Algo::Sha512 => {
                type $D = Sha512;
                $body
            }
        }
    };
}

/// A digest of up to 64 bytes.
#[derive(Clone, Copy)]
pub(super) struct Hash {
    len: u8,
    bytes: [u8; 64],
}

impl Hash {
    pub(super) fn new(src: &[u8]) -> Self {
        let mut bytes = [0u8; 64];
        let len = src.len().min(64);
        bytes[..len].copy_from_slice(&src[..len]);
        Self {
            len: len as u8,
            bytes,
        }
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// Compare digests without an early exit.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Algo {
    /// Decode the superblock's `hash_algo`, a value of the kernel's
    /// `enum hash_algo` (`include/uapi/linux/hash_info.h`).
    pub(super) fn from_disk(id: u16) -> Result<Self> {
        match id {
            2 => Ok(Self::Sha1),
            4 => Ok(Self::Sha256),
            5 => Ok(Self::Sha384),
            6 => Ok(Self::Sha512),
            7 => Ok(Self::Sha224),
            _ => Err(Error::Unsupported(format!(
                "ubifs: authentication hash algorithm {id}"
            ))),
        }
    }

    /// Digest length; also the length of the hash stored per branch.
    pub(super) fn len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha224 => "sha224",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    pub(super) fn hash(self, data: &[u8]) -> Hash {
        with_digest!(self, D => Hash::new(D::digest(data).as_ref()))
    }

    pub(super) fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Hash {
        with_digest!(self, D => {
            let mut mac = Hmac::<D>::new(key);
            for part in parts {
                mac.update(part);
            }
            Hash::new(mac.finalize().as_ref())
        })
    }
}

/// A hash in progress that can be forked: the journal hash runs from
/// the commit start node through every reference node, and each bud
/// continues from the state at its reference node.
#[derive(Clone)]
pub(super) enum Running {
    Sha1(Sha1),
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Running {
    pub(super) fn new(algo: Algo) -> Self {
        match algo {
            Algo::Sha1 => Self::Sha1(Sha1::new()),
            Algo::Sha224 => Self::Sha224(Sha224::new()),
            Algo::Sha256 => Self::Sha256(Sha256::new()),
            Algo::Sha384 => Self::Sha384(Sha384::new()),
            Algo::Sha512 => Self::Sha512(Sha512::new()),
        }
    }

    pub(super) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha1(h) => h.update(data),
            Self::Sha224(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
        }
    }

    /// The digest of everything fed so far; the hash keeps running.
    pub(super) fn current(&self) -> Hash {
        match self.clone() {
            Self::Sha1(h) => Hash::new(h.finalize().as_ref()),
            Self::Sha224(h) => Hash::new(h.finalize().as_ref()),
            Self::Sha256(h) => Hash::new(h.finalize().as_ref()),
            Self::Sha384(h) => Hash::new(h.finalize().as_ref()),
            Self::Sha512(h) => Hash::new(h.finalize().as_ref()),
        }
    }
}

/// Authentication state of an opened file system.
pub(super) struct Auth {
    pub algo: Algo,
    /// The HMAC key, when the caller supplied one: hashes and HMACs are
    /// then checked and a mismatch is an error.
    pub key: Option<Vec<u8>>,
    /// The image was signed by `mkfs.ubifs` and never mounted: it has a
    /// signature node instead of HMACs.
    pub offline_signed: bool,
}

impl Auth {
    /// Whether node hashes are to be checked.
    pub(super) fn verifying(&self) -> bool {
        self.key.is_some()
    }

    /// Check `node` against the hash its parent stores for it.
    pub(super) fn check_hash(&self, node: &[u8], want: &[u8], what: &str) -> Result<()> {
        if same(self.algo.hash(node).as_bytes(), want) {
            Ok(())
        } else {
            Err(invalid(format!("authentication: hash mismatch in {what}")))
        }
    }

    /// HMAC of a node that embeds its own HMAC at `hmac_offs`
    /// (`ubifs_node_calc_hmac`): the node from the sequence number on,
    /// without the HMAC field.
    fn node_hmac(&self, key: &[u8], node: &[u8], hmac_offs: usize) -> Option<Hash> {
        let before = node.get(8..hmac_offs)?;
        let after = node.get(hmac_offs + self.algo.len()..)?;
        Some(self.algo.hmac(key, &[before, after]))
    }

    fn check_node_hmac(&self, key: &[u8], node: &[u8], offs: usize, what: &str) -> Result<()> {
        let want = node.get(offs..offs + self.algo.len());
        let got = self.node_hmac(key, node, offs);
        match (want, got) {
            (Some(want), Some(got)) if same(got.as_bytes(), want) => Ok(()),
            _ => Err(invalid(format!("authentication: HMAC mismatch in {what}"))),
        }
    }

    /// Check what the superblock and master node allow with the key:
    /// that the key is the right one, then both HMACs. An offline-signed
    /// image has no HMACs yet; there the superblock's hash of the master
    /// node is checked instead.
    pub(super) fn check_roots(&self, sb_node: &[u8], mst_node: &[u8]) -> Result<()> {
        let Some(key) = &self.key else { return Ok(()) };
        let n = self.algo.len();
        if self.offline_signed {
            let mst = mst_node
                .get(node::CH_SZ..node::MST_NODE_SZ)
                .ok_or_else(|| invalid("master node is too short"))?;
            let want = sb_node.get(258..258 + n).unwrap_or(&[]);
            return self.check_hash(mst, want, "the master node");
        }
        let wkm = self.algo.hmac(key, &[WELL_KNOWN_MESSAGE]);
        if !same(wkm.as_bytes(), sb_node.get(192..192 + n).unwrap_or(&[])) {
            return Err(Error::InvalidArgument(
                "ubifs: the authentication key is not the one this file system was written with"
                    .into(),
            ));
        }
        let sb = sb_node
            .get(..node::SB_NODE_SZ)
            .ok_or_else(|| invalid("superblock node is too short"))?;
        self.check_node_hmac(key, sb, 128, "the superblock")?;
        let mst = mst_node
            .get(..node::MST_NODE_SZ)
            .ok_or_else(|| invalid("master node is too short"))?;
        self.check_node_hmac(key, mst, 296, "the master node")
    }

    /// Whether `hmac` (from an authentication node) is the HMAC of the
    /// running journal hash.
    pub(super) fn journal_hmac_ok(&self, key: &[u8], running: &Running, hmac: &[u8]) -> bool {
        let got = self.algo.hmac(key, &[running.current().as_bytes()]);
        hmac.get(..self.algo.len())
            .is_some_and(|want| same(got.as_bytes(), want))
    }
}
