//! Linux fscrypt (filesystem-level encryption), read side, shared by the
//! readers of the filesystems that embed it (f2fs today; ext4 and UBIFS
//! store the same contexts).
//!
//! What lives here is everything that does not depend on the host
//! filesystem:
//!
//! - [`Context`]: the per-inode encryption context (policy v1 and v2).
//! - [`MasterKeys`]: the keys a caller supplied, addressed the way the
//!   policies address them — by 8-byte descriptor (v1) or 16-byte
//!   identifier (v2) — and the per-inode key derivation
//!   ([`MasterKeys::unlock`]): AES-128-ECB with the nonce for v1,
//!   HKDF-SHA512 for v2, plus the `DIRECT_KEY`, `IV_INO_LBLK_64` and
//!   `IV_INO_LBLK_32` variants.
//! - [`FileKey`]: content-block, filename and symlink decryption, and the
//!   SipHash directory hash of encrypted+casefolded directories.
//! - [`nokey_name_encode`] / [`nokey_name_decode`]: the names the kernel
//!   shows for a directory whose key is absent.
//!
//! Modes: AES-256-XTS, AES-256-CTS-CBC, AES-128-CBC-ESSIV, AES-128-CTS-CBC,
//! SM4-XTS, SM4-CTS-CBC, Adiantum (XChaCha12 + AES-256 + NHPoly1305) and
//! AES-256-HCTR2. The block ciphers, XTS, CBC, Poly1305, SHA-2 and HKDF
//! come from `purecrypto`; it has no reduced-round ChaCha, NH, public
//! POLYVAL, XCTR or SipHash under the features this crate enables, so
//! those are implemented below. None of this code is constant-time: it
//! decrypts images offline with keys the caller already holds.
//!
//! References: `Documentation/filesystems/fscrypt.rst`, the Adiantum paper
//! (Crowley & Biggers, 2018), the HCTR2 paper (Crowley, Huckleberry &
//! Biggers, 2021), RFC 8452 (POLYVAL), RFC 8439 (ChaCha).

use purecrypto::cipher::{Aes128, Aes256, BlockCipher, Cbc, Poly1305, Sm4, Xts};
use purecrypto::hash::{Digest, Sha256, Sha512};

use crate::{Error, Result};

/// `FSCRYPT_MODE_*` numbers.
pub(crate) const MODE_AES_256_XTS: u8 = 1;
pub(crate) const MODE_AES_256_CTS: u8 = 4;
pub(crate) const MODE_AES_128_CBC: u8 = 5;
pub(crate) const MODE_AES_128_CTS: u8 = 6;
pub(crate) const MODE_SM4_XTS: u8 = 7;
pub(crate) const MODE_SM4_CTS: u8 = 8;
pub(crate) const MODE_ADIANTUM: u8 = 9;
pub(crate) const MODE_AES_256_HCTR2: u8 = 10;

/// `FSCRYPT_POLICY_FLAG_*`.
pub(crate) const FLAG_PAD_MASK: u8 = 0x03;
pub(crate) const FLAG_DIRECT_KEY: u8 = 0x04;
pub(crate) const FLAG_IV_INO_LBLK_64: u8 = 0x08;
pub(crate) const FLAG_IV_INO_LBLK_32: u8 = 0x10;

/// Shortest ciphertext a filename may have (`FSCRYPT_FNAME_MIN_MSG_LEN`).
const FNAME_MIN_MSG_LEN: usize = 16;
/// Longest filename, encrypted or not.
const NAME_MAX: usize = 255;
/// Largest raw master key (`FSCRYPT_MAX_KEY_SIZE`).
const MAX_KEY_SIZE: usize = 64;

/// HKDF application-specific info bytes (`HKDF_CONTEXT_*`).
const HKDF_KEY_IDENTIFIER: u8 = 1;
const HKDF_PER_FILE_ENC_KEY: u8 = 2;
const HKDF_DIRECT_KEY: u8 = 3;
const HKDF_IV_INO_LBLK_64_KEY: u8 = 4;
const HKDF_DIRHASH_KEY: u8 = 5;
const HKDF_IV_INO_LBLK_32_KEY: u8 = 6;
const HKDF_INODE_HASH_KEY: u8 = 7;

fn bad(msg: impl Into<String>) -> Error {
    Error::InvalidImage(msg.into())
}

/// How a policy names its master key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRef {
    /// v1: `master_key_descriptor`, chosen by whoever added the key.
    Descriptor([u8; 8]),
    /// v2: `master_key_identifier`, derived from the key itself.
    Identifier([u8; 16]),
}

impl KeyRef {
    /// Lower-case hex, as `fscryptctl` and `fscrypt` print it.
    pub(crate) fn hex(&self) -> String {
        let bytes: &[u8] = match self {
            KeyRef::Descriptor(d) => d,
            KeyRef::Identifier(i) => i,
        };
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// A decoded `struct fscrypt_context_v1` / `fscrypt_context_v2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Context {
    pub version: u8,
    pub contents_mode: u8,
    pub filenames_mode: u8,
    pub flags: u8,
    /// log2 of the data-unit size contents are encrypted in; `0` means
    /// the filesystem block size (v2 only).
    pub log2_data_unit_size: u8,
    pub key: KeyRef,
    pub nonce: [u8; 16],
}

impl Context {
    /// Decode the context stored with an inode (an xattr on f2fs/ext4/
    /// UBIFS).
    pub(crate) fn parse(raw: &[u8]) -> Result<Self> {
        let version = *raw
            .first()
            .ok_or_else(|| bad("fscrypt: empty encryption context"))?;
        match version {
            1 => {
                if raw.len() != 28 {
                    return Err(bad(format!(
                        "fscrypt: v1 context is {} bytes, expected 28",
                        raw.len()
                    )));
                }
                let mut desc = [0u8; 8];
                desc.copy_from_slice(&raw[4..12]);
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&raw[12..28]);
                Ok(Self {
                    version,
                    contents_mode: raw[1],
                    filenames_mode: raw[2],
                    flags: raw[3],
                    log2_data_unit_size: 0,
                    key: KeyRef::Descriptor(desc),
                    nonce,
                })
            }
            2 => {
                if raw.len() != 40 {
                    return Err(bad(format!(
                        "fscrypt: v2 context is {} bytes, expected 40",
                        raw.len()
                    )));
                }
                let mut id = [0u8; 16];
                id.copy_from_slice(&raw[8..24]);
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&raw[24..40]);
                Ok(Self {
                    version,
                    contents_mode: raw[1],
                    filenames_mode: raw[2],
                    flags: raw[3],
                    log2_data_unit_size: raw[4],
                    key: KeyRef::Identifier(id),
                    nonce,
                })
            }
            v => Err(Error::Unsupported(format!(
                "fscrypt: encryption context version {v}"
            ))),
        }
    }

    /// Filename padding in bytes: 4, 8, 16 or 32.
    pub(crate) fn padding(&self) -> usize {
        4usize << (self.flags & FLAG_PAD_MASK)
    }
}

/// Human-readable mode name, for error messages.
pub(crate) fn mode_name(mode: u8) -> &'static str {
    match mode {
        MODE_AES_256_XTS => "AES-256-XTS",
        MODE_AES_256_CTS => "AES-256-CTS-CBC",
        MODE_AES_128_CBC => "AES-128-CBC-ESSIV",
        MODE_AES_128_CTS => "AES-128-CTS-CBC",
        MODE_SM4_XTS => "SM4-XTS",
        MODE_SM4_CTS => "SM4-CTS-CBC",
        MODE_ADIANTUM => "Adiantum",
        MODE_AES_256_HCTR2 => "AES-256-HCTR2",
        _ => "unknown",
    }
}

/// Key size of a mode, `None` for a mode number fscrypt does not define.
fn mode_key_size(mode: u8) -> Option<usize> {
    Some(match mode {
        MODE_AES_256_XTS => 64,
        MODE_AES_256_CTS | MODE_ADIANTUM | MODE_AES_256_HCTR2 | MODE_SM4_XTS => 32,
        MODE_AES_128_CBC | MODE_AES_128_CTS | MODE_SM4_CTS => 16,
        _ => return None,
    })
}

// ---------------------------------------------------------------------
// Master keys and key derivation
// ---------------------------------------------------------------------

struct MasterKey {
    key: KeyRef,
    raw: Vec<u8>,
    /// HKDF-SHA512 pseudorandom key (v2 derivations).
    prk: [u8; 64],
}

/// The master keys a caller supplied.
#[derive(Default)]
pub(crate) struct MasterKeys {
    keys: Vec<MasterKey>,
}

fn hkdf_prk(raw: &[u8]) -> [u8; 64] {
    // fscrypt extracts with the default (all-zero, hash-length) salt.
    purecrypto::kdf::hkdf_extract::<Sha512>(&[0u8; 64], raw)
}

/// HKDF-Expand with fscrypt's info framing: `"fscrypt\0" || context ||
/// info`.
fn hkdf_expand(prk: &[u8; 64], context: u8, info: &[u8], out: &mut [u8]) {
    let mut full = Vec::with_capacity(9 + info.len());
    full.extend_from_slice(b"fscrypt\0");
    full.push(context);
    full.extend_from_slice(info);
    purecrypto::kdf::hkdf_expand::<Sha512>(prk, &full, out);
}

/// The v2 `master_key_identifier` of a raw key.
pub(crate) fn key_identifier(raw: &[u8]) -> [u8; 16] {
    let mut id = [0u8; 16];
    hkdf_expand(&hkdf_prk(raw), HKDF_KEY_IDENTIFIER, &[], &mut id);
    id
}

fn check_raw(raw: &[u8]) -> Result<()> {
    if raw.len() < 16 || raw.len() > MAX_KEY_SIZE {
        return Err(Error::InvalidArgument(format!(
            "fscrypt: master key is {} bytes, must be 16..=64",
            raw.len()
        )));
    }
    Ok(())
}

impl MasterKeys {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn insert(&mut self, key: KeyRef, raw: &[u8]) {
        self.keys.retain(|k| k.key != key);
        self.keys.push(MasterKey {
            key,
            raw: raw.to_vec(),
            prk: hkdf_prk(raw),
        });
    }

    /// Add a raw master key for v2 policies. Returns the identifier the
    /// policies that use it carry.
    pub(crate) fn add(&mut self, raw: &[u8]) -> Result<[u8; 16]> {
        check_raw(raw)?;
        let id = key_identifier(raw);
        self.insert(KeyRef::Identifier(id), raw);
        Ok(id)
    }

    /// Add a raw master key for v1 policies, under the descriptor those
    /// policies name (the descriptor is not derivable from the key).
    pub(crate) fn add_with_descriptor(&mut self, descriptor: [u8; 8], raw: &[u8]) -> Result<()> {
        check_raw(raw)?;
        self.insert(KeyRef::Descriptor(descriptor), raw);
        Ok(())
    }

    /// Derive the keys of the inode `ino` whose context is `ctx`.
    /// `Ok(None)` when the master key it names was not supplied.
    /// `fs_uuid` is the filesystem UUID (the `IV_INO_LBLK_*` keys are
    /// bound to it).
    pub(crate) fn unlock(
        &self,
        ctx: &Context,
        ino: u64,
        fs_uuid: &[u8; 16],
    ) -> Result<Option<FileKey>> {
        let Some(mk) = self.keys.iter().find(|k| k.key == ctx.key) else {
            return Ok(None);
        };
        let v2 = ctx.version == 2;
        // Flags a v1 policy cannot carry are ignored for it, as nothing
        // could have created such a file.
        let direct = ctx.flags & FLAG_DIRECT_KEY != 0;
        let lblk64 = v2 && ctx.flags & FLAG_IV_INO_LBLK_64 != 0;
        let lblk32 = v2 && ctx.flags & FLAG_IV_INO_LBLK_32 != 0;

        let derive = |mode: u8| -> Result<Cipher> {
            let size = mode_key_size(mode).ok_or_else(|| {
                Error::Unsupported(format!("fscrypt: encryption mode {mode} is not supported"))
            })?;
            let mut key = [0u8; MAX_KEY_SIZE];
            let key = &mut key[..size];
            if v2 {
                let mut info = Vec::with_capacity(17);
                info.push(mode);
                info.extend_from_slice(fs_uuid);
                if lblk64 {
                    hkdf_expand(&mk.prk, HKDF_IV_INO_LBLK_64_KEY, &info, key);
                } else if lblk32 {
                    hkdf_expand(&mk.prk, HKDF_IV_INO_LBLK_32_KEY, &info, key);
                } else if direct {
                    hkdf_expand(&mk.prk, HKDF_DIRECT_KEY, &[mode], key);
                } else {
                    hkdf_expand(&mk.prk, HKDF_PER_FILE_ENC_KEY, &ctx.nonce, key);
                }
            } else {
                let src = mk.raw.get(..size).ok_or_else(|| {
                    Error::InvalidArgument(format!(
                        "fscrypt: master key is {} bytes, {} needs {size}",
                        mk.raw.len(),
                        mode_name(mode)
                    ))
                })?;
                key.copy_from_slice(src);
                if !direct {
                    // derive_key_aes(): AES-128-ECB of the master key
                    // under the nonce.
                    let aes = Aes128::new(&ctx.nonce);
                    for chunk in key.chunks_exact_mut(16) {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(chunk);
                        aes.encrypt_block(&mut b);
                        chunk.copy_from_slice(&b);
                    }
                }
            }
            Cipher::new(mode, key)
        };

        let hashed_ino = if lblk32 {
            let mut k = [0u8; 16];
            hkdf_expand(&mk.prk, HKDF_INODE_HASH_KEY, &[], &mut k);
            siphash24(&k, &ino.to_le_bytes()) as u32
        } else {
            0
        };
        let dirhash_key = v2.then(|| {
            let mut k = [0u8; 16];
            hkdf_expand(&mk.prk, HKDF_DIRHASH_KEY, &ctx.nonce, &mut k);
            k
        });
        let iv = if lblk64 {
            IvKind::InoLblk64(ino)
        } else if lblk32 {
            IvKind::InoLblk32(hashed_ino)
        } else if direct {
            IvKind::Direct(ctx.nonce)
        } else {
            IvKind::Plain
        };
        Ok(Some(FileKey {
            contents: derive(ctx.contents_mode),
            names: derive(ctx.filenames_mode),
            iv,
            padding: ctx.padding(),
            dirhash_key,
            log2_data_unit_size: ctx.log2_data_unit_size,
        }))
    }
}

// ---------------------------------------------------------------------
// Per-inode key
// ---------------------------------------------------------------------

#[derive(Clone, Copy)]
enum IvKind {
    Plain,
    Direct([u8; 16]),
    InoLblk64(u64),
    InoLblk32(u32),
}

/// The derived keys of one inode.
pub(crate) struct FileKey {
    /// Cipher for file contents; the error explains why there is none
    /// (unknown mode, master key too short).
    contents: Result<Cipher>,
    /// Cipher for filenames and symlink targets.
    names: Result<Cipher>,
    iv: IvKind,
    padding: usize,
    dirhash_key: Option<[u8; 16]>,
    log2_data_unit_size: u8,
}

fn clone_err(e: &Error) -> Error {
    match e {
        Error::Unsupported(s) => Error::Unsupported(s.clone()),
        Error::InvalidArgument(s) => Error::InvalidArgument(s.clone()),
        other => Error::InvalidImage(other.to_string()),
    }
}

impl FileKey {
    /// `fscrypt_generate_iv()`.
    fn iv(&self, index: u64) -> [u8; 32] {
        let mut iv = [0u8; 32];
        let index = match self.iv {
            IvKind::Plain => index,
            IvKind::Direct(nonce) => {
                iv[8..24].copy_from_slice(&nonce);
                index
            }
            IvKind::InoLblk64(ino) => index | (ino << 32),
            IvKind::InoLblk32(hashed) => hashed.wrapping_add(index as u32) as u64,
        };
        iv[..8].copy_from_slice(&index.to_le_bytes());
        iv
    }

    /// log2 of the unit contents are encrypted in, `0` for "the
    /// filesystem block".
    pub(crate) fn log2_data_unit_size(&self) -> u8 {
        self.log2_data_unit_size
    }

    /// Decrypt one data unit of file contents in place. `index` is the
    /// unit's position in the file (the logical block number when the
    /// data unit is the filesystem block).
    pub(crate) fn decrypt_block(&self, index: u64, buf: &mut [u8]) -> Result<()> {
        let c = self.contents.as_ref().map_err(clone_err)?;
        c.crypt(&self.iv(index), buf, false)
    }

    /// Encrypt one data unit in place (the inverse of
    /// [`Self::decrypt_block`]).
    pub(crate) fn encrypt_block(&self, index: u64, buf: &mut [u8]) -> Result<()> {
        let c = self.contents.as_ref().map_err(clone_err)?;
        c.crypt(&self.iv(index), buf, true)
    }

    /// Decrypt an on-disk filename.
    pub(crate) fn decrypt_name(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > NAME_MAX {
            return Err(bad(format!(
                "fscrypt: encrypted name is {} bytes",
                ciphertext.len()
            )));
        }
        self.decrypt_padded(ciphertext)
    }

    /// Decrypt a NUL-padded string under the filenames cipher: a name,
    /// or a symlink target (which may be as long as a block).
    fn decrypt_padded(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < FNAME_MIN_MSG_LEN {
            return Err(bad(format!(
                "fscrypt: encrypted name is {} bytes",
                ciphertext.len()
            )));
        }
        let c = self.names.as_ref().map_err(clone_err)?;
        let mut out = ciphertext.to_vec();
        c.crypt(&self.iv(0), &mut out, false)?;
        let n = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        out.truncate(n);
        Ok(out)
    }

    /// Encrypt a filename the way the kernel stores it: NUL-padded to
    /// the policy's padding (at least 16 bytes, at most 255).
    pub(crate) fn encrypt_name(&self, name: &[u8]) -> Result<Vec<u8>> {
        if name.is_empty() || name.len() > NAME_MAX {
            return Err(Error::InvalidArgument(format!(
                "fscrypt: name of {} bytes cannot be encrypted",
                name.len()
            )));
        }
        let c = self.names.as_ref().map_err(clone_err)?;
        let len = name
            .len()
            .max(FNAME_MIN_MSG_LEN)
            .next_multiple_of(self.padding)
            .min(NAME_MAX);
        let mut out = vec![0u8; len];
        out[..name.len()].copy_from_slice(name);
        c.crypt(&self.iv(0), &mut out, true)?;
        Ok(out)
    }

    /// Decrypt a symlink body (`struct fscrypt_symlink_data`: a `__le16`
    /// ciphertext length, then the ciphertext).
    pub(crate) fn decrypt_symlink(&self, raw: &[u8]) -> Result<Vec<u8>> {
        let len = raw
            .get(..2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .ok_or_else(|| bad("fscrypt: encrypted symlink shorter than its header"))?;
        let ct = raw
            .get(2..2 + len)
            .ok_or_else(|| bad("fscrypt: encrypted symlink target runs past its storage"))?;
        self.decrypt_padded(ct)
    }

    /// The directory hash of an encrypted+casefolded directory:
    /// SipHash-2-4 of the casefolded name under the per-directory key.
    /// `None` for a v1 policy, which cannot be combined with casefolding.
    pub(crate) fn dirhash(&self, casefolded_name: &[u8]) -> Option<u64> {
        self.dirhash_key.map(|k| siphash24(&k, casefolded_name))
    }
}

// ---------------------------------------------------------------------
// No-key names
// ---------------------------------------------------------------------

/// Ciphertext bytes a no-key name carries verbatim
/// (`sizeof(fscrypt_nokey_name::bytes)`).
const NOKEY_BYTES: usize = 149;

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(src: &[u8]) -> String {
    let mut out = String::with_capacity(src.len().div_ceil(3) * 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for &b in src {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(B64URL[((acc >> bits) & 0x3F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B64URL[((acc << (6 - bits)) & 0x3F) as usize] as char);
    }
    out
}

fn b64url_decode(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in src {
        let v = B64URL.iter().position(|&x| x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Leftover bits must be zero padding, as the kernel's decoder
    // requires.
    if acc & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

/// The name the kernel presents for an encrypted directory entry when
/// the directory's key is absent: base64url (no padding) of
/// `{ dirhash[2], ciphertext[..149], sha256(ciphertext[149..]) }`, the
/// digest only present for longer names. `hash` / `minor_hash` are the
/// filesystem's directory hash of the entry (f2fs passes its 32-bit
/// dentry hash and 0).
pub(crate) fn nokey_name_encode(hash: u32, minor_hash: u32, ciphertext: &[u8]) -> String {
    let mut raw = Vec::with_capacity(8 + NOKEY_BYTES + 32);
    raw.extend_from_slice(&hash.to_le_bytes());
    raw.extend_from_slice(&minor_hash.to_le_bytes());
    if ciphertext.len() <= NOKEY_BYTES {
        raw.extend_from_slice(ciphertext);
    } else {
        raw.extend_from_slice(&ciphertext[..NOKEY_BYTES]);
        raw.extend_from_slice(Sha256::digest(&ciphertext[NOKEY_BYTES..]).as_ref());
    }
    b64url_encode(&raw)
}

/// A decoded no-key name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NokeyName {
    pub hash: u32,
    pub minor_hash: u32,
    /// The first (up to 149) ciphertext bytes.
    pub bytes: Vec<u8>,
    /// SHA-256 of the ciphertext past those bytes, for long names.
    pub sha256: Option<[u8; 32]>,
}

impl NokeyName {
    /// Whether the on-disk (encrypted) name `ciphertext` is the entry
    /// this no-key name stands for (`fscrypt_match_name()`).
    pub(crate) fn matches(&self, ciphertext: &[u8]) -> bool {
        match &self.sha256 {
            None => ciphertext == self.bytes.as_slice(),
            Some(digest) => {
                ciphertext.len() > NOKEY_BYTES
                    && ciphertext[..NOKEY_BYTES] == self.bytes[..]
                    && Sha256::digest(&ciphertext[NOKEY_BYTES..]).as_ref() == digest
            }
        }
    }
}

/// Decode a name produced by [`nokey_name_encode`]. `None` when `name`
/// is not a well-formed no-key name.
pub(crate) fn nokey_name_decode(name: &str) -> Option<NokeyName> {
    let raw = b64url_decode(name.as_bytes())?;
    if raw.len() < 8 + FNAME_MIN_MSG_LEN || raw.len() > 8 + NOKEY_BYTES + 32 {
        return None;
    }
    let hash = u32::from_le_bytes(raw[0..4].try_into().ok()?);
    let minor_hash = u32::from_le_bytes(raw[4..8].try_into().ok()?);
    let body = &raw[8..];
    if body.len() <= NOKEY_BYTES {
        return Some(NokeyName {
            hash,
            minor_hash,
            bytes: body.to_vec(),
            sha256: None,
        });
    }
    if body.len() != NOKEY_BYTES + 32 {
        return None;
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&body[NOKEY_BYTES..]);
    Some(NokeyName {
        hash,
        minor_hash,
        bytes: body[..NOKEY_BYTES].to_vec(),
        sha256: Some(digest),
    })
}

// ---------------------------------------------------------------------
// Ciphers
// ---------------------------------------------------------------------

enum Cipher {
    XtsAes256(Xts<Aes256>),
    XtsSm4(Xts<Sm4>),
    CtsAes256(Aes256),
    CtsAes128(Aes128),
    CtsSm4(Sm4),
    /// AES-128-CBC with ESSIV: the IV is encrypted under
    /// AES-256(SHA-256(key)).
    CbcEssiv {
        data: Aes128,
        essiv: Aes256,
    },
    Adiantum(Box<Adiantum>),
    Hctr2(Box<Hctr2>),
}

fn arr<const N: usize>(b: &[u8]) -> Result<[u8; N]> {
    b.try_into()
        .map_err(|_| Error::InvalidArgument("fscrypt: wrong key length for mode".into()))
}

impl Cipher {
    fn new(mode: u8, key: &[u8]) -> Result<Self> {
        Ok(match mode {
            MODE_AES_256_XTS => {
                let k1: [u8; 32] = arr(key.get(..32).unwrap_or(&[]))?;
                let k2: [u8; 32] = arr(key.get(32..).unwrap_or(&[]))?;
                Cipher::XtsAes256(Xts::new(Aes256::new(&k1), Aes256::new(&k2)))
            }
            MODE_SM4_XTS => {
                let k1: [u8; 16] = arr(key.get(..16).unwrap_or(&[]))?;
                let k2: [u8; 16] = arr(key.get(16..).unwrap_or(&[]))?;
                Cipher::XtsSm4(Xts::new(Sm4::new(&k1), Sm4::new(&k2)))
            }
            MODE_AES_256_CTS => Cipher::CtsAes256(Aes256::new(&arr(key)?)),
            MODE_AES_128_CTS => Cipher::CtsAes128(Aes128::new(&arr(key)?)),
            MODE_SM4_CTS => Cipher::CtsSm4(Sm4::new(&arr(key)?)),
            MODE_AES_128_CBC => {
                let k: [u8; 16] = arr(key)?;
                let salt = Sha256::digest(&k);
                Cipher::CbcEssiv {
                    data: Aes128::new(&k),
                    essiv: Aes256::new(&arr(salt.as_ref())?),
                }
            }
            MODE_ADIANTUM => Cipher::Adiantum(Box::new(Adiantum::new(&arr(key)?))),
            MODE_AES_256_HCTR2 => Cipher::Hctr2(Box::new(Hctr2::new(&arr(key)?))),
            m => {
                return Err(Error::Unsupported(format!(
                    "fscrypt: encryption mode {m} is not supported"
                )));
            }
        })
    }

    /// Encrypt or decrypt `buf` in place under the 32-byte fscrypt IV
    /// (16-byte-IV modes use its first half).
    fn crypt(&self, iv: &[u8; 32], buf: &mut [u8], enc: bool) -> Result<()> {
        let mut iv16 = [0u8; 16];
        iv16.copy_from_slice(&iv[..16]);
        let short = || bad("fscrypt: ciphertext length is invalid for its mode");
        match self {
            Cipher::XtsAes256(x) => xts_crypt(x, &iv16, buf, enc),
            Cipher::XtsSm4(x) => xts_crypt(x, &iv16, buf, enc),
            Cipher::CtsAes256(c) => cts_crypt(c, &iv16, buf, enc),
            Cipher::CtsAes128(c) => cts_crypt(c, &iv16, buf, enc),
            Cipher::CtsSm4(c) => cts_crypt(c, &iv16, buf, enc),
            Cipher::CbcEssiv { data, essiv } => {
                if buf.is_empty() || !buf.len().is_multiple_of(16) {
                    return Err(short());
                }
                essiv.encrypt_block(&mut iv16);
                let mut cbc = Cbc::new(data.clone(), &iv16);
                if enc {
                    cbc.encrypt(buf).map_err(|_| short())
                } else {
                    cbc.decrypt(buf).map_err(|_| short())
                }
            }
            Cipher::Adiantum(a) => a.crypt(iv, buf, enc),
            Cipher::Hctr2(h) => h.crypt(iv, buf, enc),
        }
    }
}

fn xts_crypt<C: BlockCipher>(x: &Xts<C>, iv: &[u8; 16], buf: &mut [u8], enc: bool) -> Result<()> {
    let sector = u128::from_le_bytes(*iv);
    let r = if enc {
        x.encrypt_sector(sector, buf)
    } else {
        x.decrypt_sector(sector, buf)
    };
    r.map_err(|_| bad("fscrypt: XTS data unit shorter than one cipher block"))
}

fn xor16(a: &mut [u8; 16], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= *y;
    }
}

fn block16(b: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = b.len().min(16);
    out[..n].copy_from_slice(&b[..n]);
    out
}

/// CBC with ciphertext stealing, the Linux `cts(cbc(...))` flavour
/// (CS3): a single block is plain CBC; otherwise the final two blocks
/// are always swapped, the last one truncated to the message length.
fn cts_crypt<C: BlockCipher>(c: &C, iv: &[u8; 16], buf: &mut [u8], enc: bool) -> Result<()> {
    let n = buf.len();
    if n < 16 {
        return Err(bad("fscrypt: CTS message shorter than one cipher block"));
    }
    // Length of the final (possibly partial) block, 1..=16, and the
    // offset of the block before it.
    let tail = if n == 16 { 0 } else { n - 16 * ((n - 1) / 16) };
    let head_end = if n == 16 { 16 } else { n - tail - 16 };
    let mut prev = *iv;
    for chunk in buf[..head_end].chunks_exact_mut(16) {
        let mut b = block16(chunk);
        if enc {
            xor16(&mut b, &prev);
            c.encrypt_block(&mut b);
            prev = b;
        } else {
            let ct = b;
            c.decrypt_block(&mut b);
            xor16(&mut b, &prev);
            prev = ct;
        }
        chunk.copy_from_slice(&b);
    }
    if n == 16 {
        return Ok(());
    }
    let (a, b) = buf[head_end..].split_at_mut(16);
    if enc {
        // a = P[n-1] (full), b = P[n] (partial).
        let mut x = block16(a);
        xor16(&mut x, &prev);
        c.encrypt_block(&mut x);
        let mut last = block16(b);
        xor16(&mut last, &x);
        c.encrypt_block(&mut last);
        a.copy_from_slice(&last);
        b.copy_from_slice(&x[..tail]);
    } else {
        // a = E(P[n] padded ^ X) (full), b = X[..tail].
        let mut d = block16(a);
        c.decrypt_block(&mut d);
        let mut x = d;
        x[..tail].copy_from_slice(b);
        // P[n] = D ^ X over the stolen prefix.
        let mut last = d;
        xor16(&mut last, &x);
        let mut p = x;
        c.decrypt_block(&mut p);
        xor16(&mut p, &prev);
        a.copy_from_slice(&p);
        b.copy_from_slice(&last[..tail]);
    }
    Ok(())
}

// ---------------------------------------------------------------------
// ChaCha (any even round count) and XChaCha
// ---------------------------------------------------------------------

fn chacha_permute(x: &mut [u32; 16], rounds: usize) {
    #[inline(always)]
    fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    }
    for _ in 0..rounds / 2 {
        qr(x, 0, 4, 8, 12);
        qr(x, 1, 5, 9, 13);
        qr(x, 2, 6, 10, 14);
        qr(x, 3, 7, 11, 15);
        qr(x, 0, 5, 10, 15);
        qr(x, 1, 6, 11, 12);
        qr(x, 2, 7, 8, 13);
        qr(x, 3, 4, 9, 14);
    }
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn chacha_state(key: &[u8; 32], tail: &[u8; 16]) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[0] = 0x6170_7865;
    s[1] = 0x3320_646e;
    s[2] = 0x7962_2d32;
    s[3] = 0x6b20_6574;
    for i in 0..8 {
        s[4 + i] = le32(&key[i * 4..]);
    }
    for i in 0..4 {
        s[12 + i] = le32(&tail[i * 4..]);
    }
    s
}

/// XOR `buf` with the ChaCha keystream of `state` (words 12 and 13 form
/// the 64-bit block counter).
fn chacha_xor(mut state: [u32; 16], rounds: usize, buf: &mut [u8]) {
    for chunk in buf.chunks_mut(64) {
        let mut x = state;
        chacha_permute(&mut x, rounds);
        for (i, b) in chunk.iter_mut().enumerate() {
            let w = x[i / 4].wrapping_add(state[i / 4]);
            *b ^= (w >> (8 * (i % 4))) as u8;
        }
        state[12] = state[12].wrapping_add(1);
        if state[12] == 0 {
            state[13] = state[13].wrapping_add(1);
        }
    }
}

/// XOR `buf` with XChaCha keystream: 24-byte nonce, block counter 0.
fn xchacha_xor(key: &[u8; 32], nonce: &[u8; 24], rounds: usize, buf: &mut [u8]) {
    let mut head = [0u8; 16];
    head.copy_from_slice(&nonce[..16]);
    let mut h = chacha_state(key, &head);
    chacha_permute(&mut h, rounds);
    let mut subkey = [0u8; 32];
    for (i, w) in h[0..4].iter().chain(&h[12..16]).enumerate() {
        subkey[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    let mut tail = [0u8; 16];
    tail[8..16].copy_from_slice(&nonce[16..24]);
    chacha_xor(chacha_state(&subkey, &tail), rounds, buf);
}

// ---------------------------------------------------------------------
// Adiantum: XChaCha12, AES-256, NHPoly1305
// ---------------------------------------------------------------------

const NH_MESSAGE_BYTES: usize = 1024;
const NH_KEY_WORDS: usize = 268;

struct Adiantum {
    stream_key: [u8; 32],
    block: Aes256,
    /// Poly1305 `r` for the header hash, as a key with a zero `s`.
    header_key: [u8; 32],
    /// Poly1305 `r` for the message hash.
    message_key: [u8; 32],
    nh_key: Box<[u32; NH_KEY_WORDS]>,
}

/// NH over `msg` (a multiple of 16 bytes, at most 1024): four 64-bit
/// sums, each pass reading the key 4 words further on.
fn nh(key: &[u32; NH_KEY_WORDS], msg: &[u8]) -> [u8; 32] {
    let mut sums = [0u64; 4];
    for (unit, m) in msg.chunks_exact(16).enumerate() {
        let k = &key[unit * 4..unit * 4 + 16];
        let m0 = le32(&m[0..]);
        let m1 = le32(&m[4..]);
        let m2 = le32(&m[8..]);
        let m3 = le32(&m[12..]);
        for (pass, sum) in sums.iter_mut().enumerate() {
            let kp = &k[pass * 4..pass * 4 + 4];
            *sum = sum
                .wrapping_add(
                    (m0.wrapping_add(kp[0]) as u64).wrapping_mul(m2.wrapping_add(kp[2]) as u64),
                )
                .wrapping_add(
                    (m1.wrapping_add(kp[1]) as u64).wrapping_mul(m3.wrapping_add(kp[3]) as u64),
                );
        }
    }
    let mut out = [0u8; 32];
    for (i, s) in sums.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&s.to_le_bytes());
    }
    out
}

impl Adiantum {
    fn new(key: &[u8; 32]) -> Self {
        // Subkeys are the XChaCha12 keystream under nonce 1: the AES
        // key, the two Poly1305 keys, then the NH key.
        let mut derived = [0u8; 32 + 16 + 16 + NH_KEY_WORDS * 4];
        let mut nonce = [0u8; 24];
        nonce[0] = 1;
        xchacha_xor(key, &nonce, 12, &mut derived);
        let mut aes_key = [0u8; 32];
        aes_key.copy_from_slice(&derived[..32]);
        let mut header_key = [0u8; 32];
        header_key[..16].copy_from_slice(&derived[32..48]);
        let mut message_key = [0u8; 32];
        message_key[..16].copy_from_slice(&derived[48..64]);
        let mut nh_key = Box::new([0u32; NH_KEY_WORDS]);
        for (i, w) in nh_key.iter_mut().enumerate() {
            *w = le32(&derived[64 + i * 4..]);
        }
        Self {
            stream_key: *key,
            block: Aes256::new(&aes_key),
            header_key,
            message_key,
            nh_key,
        }
    }

    /// H(T, L): Poly1305 of the length header and tweak, plus Poly1305
    /// of the NH digests of `bulk`, added modulo 2^128.
    fn hash(&self, tweak: &[u8; 32], bulk: &[u8]) -> u128 {
        let mut p = Poly1305::new(&self.header_key);
        let mut header = [0u8; 16];
        header[..8].copy_from_slice(&((bulk.len() as u64) * 8).to_le_bytes());
        p.update(&header);
        p.update(tweak);
        let header_hash = u128::from_le_bytes(p.finish());

        let mut p = Poly1305::new(&self.message_key);
        for chunk in bulk.chunks(NH_MESSAGE_BYTES) {
            let digest = if chunk.len().is_multiple_of(16) {
                nh(&self.nh_key, chunk)
            } else {
                let mut padded = [0u8; NH_MESSAGE_BYTES];
                padded[..chunk.len()].copy_from_slice(chunk);
                nh(&self.nh_key, &padded[..chunk.len().next_multiple_of(16)])
            };
            p.update(&digest);
        }
        header_hash.wrapping_add(u128::from_le_bytes(p.finish()))
    }

    fn crypt(&self, tweak: &[u8; 32], buf: &mut [u8], enc: bool) -> Result<()> {
        if buf.len() < 16 {
            return Err(bad("fscrypt: Adiantum message shorter than 16 bytes"));
        }
        let (bulk, right) = buf.split_at_mut(buf.len() - 16);
        let mut mid = u128::from_le_bytes(block16(right))
            .wrapping_add(self.hash(tweak, bulk))
            .to_le_bytes();
        if enc {
            self.block.encrypt_block(&mut mid);
        }
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(&mid);
        nonce[16] = 1;
        xchacha_xor(&self.stream_key, &nonce, 12, bulk);
        if !enc {
            self.block.decrypt_block(&mut mid);
        }
        let out = u128::from_le_bytes(mid).wrapping_sub(self.hash(tweak, bulk));
        right.copy_from_slice(&out.to_le_bytes());
        Ok(())
    }
}

// ---------------------------------------------------------------------
// HCTR2: AES-256, XCTR, POLYVAL
// ---------------------------------------------------------------------

/// POLYVAL's `dot`: `a * b * x^-128` in GF(2^128) modulo
/// `x^128 + x^127 + x^126 + x^121 + 1`, bit `i` of the little-endian
/// integer being the coefficient of `x^i` (RFC 8452 §3).
fn polyval_dot(a: u128, b: u128) -> u128 {
    let mut r = 0u128;
    for i in 0..128 {
        if (a >> i) & 1 == 1 {
            r ^= b;
        }
        // Divide by x.
        let odd = r & 1 == 1;
        r >>= 1;
        if odd {
            r ^= 0xE1u128 << 120;
        }
    }
    r
}

/// POLYVAL over whole 16-byte blocks.
fn polyval_update(h: u128, acc: &mut u128, blocks: &[u8]) {
    for b in blocks.chunks_exact(16) {
        *acc = polyval_dot(*acc ^ u128::from_le_bytes(block16(b)), h);
    }
}

struct Hctr2 {
    block: Aes256,
    /// POLYVAL key: E(0).
    h: u128,
    /// E(1), mixed into the XCTR IV.
    l: [u8; 16],
}

impl Hctr2 {
    fn new(key: &[u8; 32]) -> Self {
        let block = Aes256::new(key);
        let mut h = [0u8; 16];
        block.encrypt_block(&mut h);
        let mut l = [0u8; 16];
        l[0] = 1;
        block.encrypt_block(&mut l);
        Self {
            block,
            h: u128::from_le_bytes(h),
            l,
        }
    }

    /// H(T, bulk): POLYVAL of the tweak-length block, the tweak, and the
    /// message padded with a 1 bit when it is not block-aligned.
    fn hash(&self, tweak: &[u8; 32], bulk: &[u8]) -> [u8; 16] {
        let rem = bulk.len() % 16;
        let mut acc = 0u128;
        let mut len_block = [0u8; 16];
        let v = (tweak.len() as u64) * 8 * 2 + 2 + u64::from(rem != 0);
        len_block[..8].copy_from_slice(&v.to_le_bytes());
        polyval_update(self.h, &mut acc, &len_block);
        polyval_update(self.h, &mut acc, tweak);
        let full = bulk.len() - rem;
        polyval_update(self.h, &mut acc, &bulk[..full]);
        if rem != 0 {
            let mut last = [0u8; 16];
            last[..rem].copy_from_slice(&bulk[full..]);
            last[rem] = 1;
            polyval_update(self.h, &mut acc, &last);
        }
        acc.to_le_bytes()
    }

    fn crypt(&self, tweak: &[u8; 32], buf: &mut [u8], enc: bool) -> Result<()> {
        if buf.len() < 16 {
            return Err(bad("fscrypt: HCTR2 message shorter than 16 bytes"));
        }
        let (first, bulk) = buf.split_at_mut(16);
        let mut mm = block16(first);
        xor16(&mut mm, &self.hash(tweak, bulk));
        let mut uu = mm;
        if enc {
            self.block.encrypt_block(&mut uu);
        } else {
            self.block.decrypt_block(&mut uu);
        }
        let mut s = mm;
        xor16(&mut s, &uu);
        xor16(&mut s, &self.l);
        // XCTR: keystream block i (from 1) is E(S ^ le(i)).
        for (i, chunk) in bulk.chunks_mut(16).enumerate() {
            let mut ks = (u128::from_le_bytes(s) ^ (i as u128 + 1)).to_le_bytes();
            self.block.encrypt_block(&mut ks);
            for (b, k) in chunk.iter_mut().zip(ks) {
                *b ^= k;
            }
        }
        xor16(&mut uu, &self.hash(tweak, bulk));
        first.copy_from_slice(&uu);
        Ok(())
    }
}

// ---------------------------------------------------------------------
// SipHash-2-4
// ---------------------------------------------------------------------

pub(crate) fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap_or([0; 8]));
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap_or([0; 8]));
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13);
        v[1] ^= v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16);
        v[3] ^= v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21);
        v[3] ^= v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17);
        v[1] ^= v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let m = u64::from_le_bytes(c.try_into().unwrap_or([0; 8]));
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = [0u8; 8];
    let rem = chunks.remainder();
    last[..rem.len()].copy_from_slice(rem);
    last[7] = data.len() as u8;
    let m = u64::from_le_bytes(last);
    v[3] ^= m;
    round(&mut v);
    round(&mut v);
    v[0] ^= m;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8439 §2.3.2 block function vector: the in-tree ChaCha core at
    /// 20 rounds.
    #[test]
    fn chacha20_rfc8439_block() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut tail = [0u8; 16];
        tail[0] = 1; // counter
        tail[4..16].copy_from_slice(&hex("000000090000004a00000000"));
        let mut buf = [0u8; 64];
        chacha_xor(chacha_state(&key, &tail), 20, &mut buf);
        assert_eq!(
            buf[..32],
            hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e")[..]
        );
    }

    /// RFC 8452 Appendix A POLYVAL example.
    #[test]
    fn polyval_rfc8452() {
        let h = u128::from_le_bytes(hex("25629347589242761d31f826ba4b757b").try_into().unwrap());
        let mut acc = 0;
        polyval_update(
            h,
            &mut acc,
            &hex("4f4f95668c83dfb6401762bb2d01a262d1a24ddd2721d006bbe45f20d3c9f362"),
        );
        assert_eq!(
            acc.to_le_bytes()[..],
            hex("f7a3b47b846119fae5b7866cf5e5b77e")[..]
        );
    }

    /// SipHash reference vectors (Aumasson & Bernstein, `vectors.h`):
    /// key 00..0f, messages 00.. of length 0, 1, 8 and 15.
    #[test]
    fn siphash24_reference() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let msg: Vec<u8> = (0..15u8).collect();
        assert_eq!(siphash24(&key, &msg[..0]), 0x726f_db47_dd0e_0e31);
        assert_eq!(siphash24(&key, &msg[..1]), 0x74f8_39c5_93dc_67fd);
        assert_eq!(siphash24(&key, &msg[..8]), 0x93f5_f579_9a93_2462);
        assert_eq!(siphash24(&key, &msg[..15]), 0xa129_ca61_49be_45e5);
    }

    fn file_key(contents: u8, names: u8, key: &[u8]) -> FileKey {
        FileKey {
            contents: Cipher::new(contents, &key[..mode_key_size(contents).unwrap()]),
            names: Cipher::new(names, &key[..mode_key_size(names).unwrap()]),
            iv: IvKind::Plain,
            padding: 4,
            dirhash_key: None,
            log2_data_unit_size: 0,
        }
    }

    /// Known answers from the Linux 6.8 crypto API (AF_ALG `skcipher`
    /// sockets in the fixture container, see `tests/f2fs.rs`): key bytes
    /// `i*7+3`, IV bytes `0xA0+i`, plaintext bytes `i*13+5`.
    #[test]
    fn kernel_known_answers() {
        let key: Vec<u8> = (0..64u32).map(|i| (i * 7 + 3) as u8).collect();
        let iv: [u8; 32] = core::array::from_fn(|i| 0xA0 + i as u8);
        let pt = |n: usize| -> Vec<u8> { (0..n as u32).map(|i| (i * 13 + 5) as u8).collect() };
        let cases: &[(u8, usize, &str)] = &[
            (MODE_AES_256_XTS, 48, KAT_XTS_48),
            (MODE_AES_256_CTS, 16, KAT_CTS256_16),
            (MODE_AES_256_CTS, 32, KAT_CTS256_32),
            (MODE_AES_256_CTS, 37, KAT_CTS256_37),
            (MODE_AES_128_CTS, 53, KAT_CTS128_53),
            (MODE_AES_128_CBC, 48, KAT_ESSIV_48),
            (MODE_ADIANTUM, 16, KAT_ADIANTUM_16),
            (MODE_ADIANTUM, 37, KAT_ADIANTUM_37),
            (MODE_ADIANTUM, 1100, KAT_ADIANTUM_1100),
            (MODE_AES_256_HCTR2, 16, KAT_HCTR2_16),
            (MODE_AES_256_HCTR2, 37, KAT_HCTR2_37),
            (MODE_AES_256_HCTR2, 64, KAT_HCTR2_64),
        ];
        for &(mode, n, want) in cases {
            let c = Cipher::new(mode, &key[..mode_key_size(mode).unwrap()]).unwrap();
            let mut buf = pt(n);
            c.crypt(&iv, &mut buf, true).unwrap();
            let got: String = buf.iter().map(|b| format!("{b:02x}")).collect();
            // Long vectors are pinned by their SHA-256.
            if want.len() == 64 && n != 32 {
                let d: String = Sha256::digest(&buf)
                    .as_ref()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                assert_eq!(d, want, "{} len {n}", mode_name(mode));
            } else {
                assert_eq!(got, want, "{} len {n}", mode_name(mode));
            }
            c.crypt(&iv, &mut buf, false).unwrap();
            assert_eq!(buf, pt(n), "{} len {n} round trip", mode_name(mode));
        }
    }

    const KAT_XTS_48: &str = "d13f46c384f020917342699e614004385088f5f770d54285964c73c60de0fcca61dbaba121dcb1084f2786fdf221678c";
    const KAT_CTS256_16: &str = "ad789c45eb24bdbf7aeda10684b917c3";
    const KAT_CTS256_32: &str = "a98744fb122b3599ae714e19577af136ad789c45eb24bdbf7aeda10684b917c3";
    const KAT_CTS256_37: &str =
        "ad789c45eb24bdbf7aeda10684b917c3f46809e5e40868dc2483a382e906c895a98744fb12";
    const KAT_CTS128_53: &str = "25e50afff99b64b5752573b28716c074266cbda62b134a53099b0b8254b5ac8d516d29552ed752247239e20ce1adf1f7572aed4a52";
    const KAT_ESSIV_48: &str = "25bbba9063a12988e118ac3689284e2bffecd449805129b9e7ff164a073f504e4e15320ca763c9266171cd482fcbd8a0";
    const KAT_ADIANTUM_16: &str = "29ca9ac8b4ccc3bd60299c994a895297";
    const KAT_ADIANTUM_37: &str =
        "fec95fbd4f86dd36425d8133e8ec54e0edcf111656f3688cef2118ae700a0fec1052cc0386";
    /// SHA-256 of the 1100-byte ciphertext.
    const KAT_ADIANTUM_1100: &str =
        "eef93e5d0c8dc23c58e906336b997afded995593ad1c7350b7d8ee79399636c1";
    const KAT_HCTR2_16: &str = "9659aaee1e2f071a2d10bcfdc6f66ca5";
    const KAT_HCTR2_37: &str =
        "38495dfd7d22dc3fed9b856fe10c794e5d3f8cea29fa35c34859b12893eaa07422d991aa1b";
    const KAT_HCTR2_64: &str = "8f405c201381f751fbfc2c55cf1890923977beef737ada23e36d7caeaa01298765b9c2f33a6d1c01f1a6ab5a31549c76a0673e6b8077e00b882ff516e24ce832";

    #[test]
    fn every_mode_round_trips_all_lengths() {
        let key: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(31).wrapping_add(9))
            .collect();
        let iv: [u8; 32] = core::array::from_fn(|i| 3 * i as u8);
        for mode in [
            MODE_AES_256_CTS,
            MODE_AES_128_CTS,
            MODE_SM4_CTS,
            MODE_ADIANTUM,
            MODE_AES_256_HCTR2,
        ] {
            let c = Cipher::new(mode, &key[..mode_key_size(mode).unwrap()]).unwrap();
            for n in (16..=80).chain([255, 1024, 1039, 4096]) {
                let plain: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
                let mut buf = plain.clone();
                c.crypt(&iv, &mut buf, true).unwrap();
                assert_ne!(buf, plain);
                c.crypt(&iv, &mut buf, false).unwrap();
                assert_eq!(buf, plain, "{} len {n}", mode_name(mode));
            }
            assert!(c.crypt(&iv, &mut [0u8; 15], false).is_err());
        }
        for mode in [MODE_AES_256_XTS, MODE_SM4_XTS, MODE_AES_128_CBC] {
            let c = Cipher::new(mode, &key[..mode_key_size(mode).unwrap()]).unwrap();
            let plain: Vec<u8> = (0..4096).map(|i| (i * 7) as u8).collect();
            let mut buf = plain.clone();
            c.crypt(&iv, &mut buf, true).unwrap();
            c.crypt(&iv, &mut buf, false).unwrap();
            assert_eq!(buf, plain);
        }
    }

    #[test]
    fn names_pad_and_strip() {
        let key: Vec<u8> = (0..64u8).collect();
        let mut fk = file_key(MODE_AES_256_XTS, MODE_AES_256_CTS, &key);
        for (pad, name, want_len) in [
            (4, &b"a"[..], 16),
            (32, b"a", 32),
            (4, b"seventeen chars!!", 20),
        ] {
            fk.padding = pad;
            let ct = fk.encrypt_name(name).unwrap();
            assert_eq!(ct.len(), want_len);
            assert_eq!(fk.decrypt_name(&ct).unwrap(), name);
        }
        fk.padding = 32;
        let long = vec![b'x'; 250];
        let ct = fk.encrypt_name(&long).unwrap();
        assert_eq!(ct.len(), 255);
        assert_eq!(fk.decrypt_name(&ct).unwrap(), long);
        assert!(fk.decrypt_name(&[0u8; 8]).is_err());
        let mut sym = (ct.len() as u16).to_le_bytes().to_vec();
        sym.extend_from_slice(&ct);
        assert_eq!(fk.decrypt_symlink(&sym).unwrap(), long);
        assert!(fk.decrypt_symlink(&sym[..40]).is_err());
    }

    #[test]
    fn nokey_names_round_trip() {
        let short: Vec<u8> = (0..32u8).collect();
        let n = nokey_name_encode(0xDEAD_BEEF, 0, &short);
        assert!(!n.contains('=') && !n.contains('/') && !n.contains('+'));
        let d = nokey_name_decode(&n).unwrap();
        assert_eq!((d.hash, d.minor_hash), (0xDEAD_BEEF, 0));
        assert!(d.matches(&short));
        assert!(!d.matches(&short[..31]));

        let long: Vec<u8> = (0..255u32).map(|i| (i * 3) as u8).collect();
        let n = nokey_name_encode(7, 9, &long);
        assert_eq!(n.len(), (8usize + 149 + 32).div_ceil(3) * 4);
        let d = nokey_name_decode(&n).unwrap();
        assert!(d.sha256.is_some() && d.matches(&long));
        let mut other = long.clone();
        other[200] ^= 1;
        assert!(!d.matches(&other));

        assert!(nokey_name_decode("not base64 !").is_none());
        assert!(nokey_name_decode("AAAA").is_none());
    }

    #[test]
    fn contexts_parse() {
        let mut v1 = vec![1, 1, 4, 0x02];
        v1.extend_from_slice(&[0x11; 8]);
        v1.extend_from_slice(&[0x22; 16]);
        let c = Context::parse(&v1).unwrap();
        assert_eq!(c.key, KeyRef::Descriptor([0x11; 8]));
        assert_eq!((c.padding(), c.nonce), (16, [0x22; 16]));

        let mut v2 = vec![2, 9, 9, 0x07, 0, 0, 0, 0];
        v2.extend_from_slice(&[0x33; 16]);
        v2.extend_from_slice(&[0x44; 16]);
        let c = Context::parse(&v2).unwrap();
        assert_eq!(c.key, KeyRef::Identifier([0x33; 16]));
        assert_eq!(c.padding(), 32);
        assert_eq!(c.key.hex(), "33".repeat(16));

        assert!(Context::parse(&[]).is_err());
        assert!(Context::parse(&v1[..27]).is_err());
        assert!(Context::parse(&v2[..39]).is_err());
        assert!(Context::parse(&[3; 40]).is_err());
    }

    #[test]
    fn unlock_needs_the_named_key() {
        let mut keys = MasterKeys::new();
        let raw = [7u8; 64];
        let id = keys.add(&raw).unwrap();
        assert!(keys.add(&[0u8; 8]).is_err());
        let mut ctx = Context {
            version: 2,
            contents_mode: MODE_AES_256_XTS,
            filenames_mode: MODE_AES_256_CTS,
            flags: 0,
            log2_data_unit_size: 0,
            key: KeyRef::Identifier(id),
            nonce: [5; 16],
        };
        let fk = keys.unlock(&ctx, 9, &[0; 16]).unwrap().unwrap();
        let ct = fk.encrypt_name(b"hello").unwrap();
        assert_eq!(fk.decrypt_name(&ct).unwrap(), b"hello");
        assert!(fk.dirhash(b"hello").is_some());
        ctx.key = KeyRef::Identifier([0; 16]);
        assert!(keys.unlock(&ctx, 9, &[0; 16]).unwrap().is_none());

        // v1 needs the descriptor and a key long enough for the mode.
        ctx.version = 1;
        ctx.key = KeyRef::Descriptor([1; 8]);
        assert!(keys.unlock(&ctx, 9, &[0; 16]).unwrap().is_none());
        keys.add_with_descriptor([1; 8], &[9u8; 32]).unwrap();
        let fk = keys.unlock(&ctx, 9, &[0; 16]).unwrap().unwrap();
        assert!(fk.decrypt_block(0, &mut [0u8; 4096]).is_err());
        assert!(fk.encrypt_name(b"x").is_ok());
        // An undefined mode surfaces only when that cipher is needed.
        ctx.contents_mode = 200;
        let fk = keys.unlock(&ctx, 9, &[0; 16]).unwrap().unwrap();
        assert!(matches!(
            fk.decrypt_block(0, &mut [0u8; 4096]),
            Err(Error::Unsupported(_))
        ));
    }
}
