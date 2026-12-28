//! Native encryption: wrapping-key derivation, master-key unwrap and block
//! decryption (AES-CCM / AES-GCM).

use super::pool::Bp;
use super::{En, bad};
use crate::{Error, Result};
use purecrypto::cipher::{Aes128, Aes192, Aes256, BlockCipher, Ccm, Gcm};
use purecrypto::hash::{Sha1, Sha512};
use purecrypto::kdf::{try_hkdf, try_pbkdf2};

/// A user-supplied wrapping key for an encrypted dataset.
#[derive(Clone)]
pub enum Key {
    /// `keyformat=passphrase`: stretched with the dataset's PBKDF2 salt
    /// and iteration count.
    Passphrase(String),
    /// `keyformat=raw`: the 32 key bytes.
    Raw([u8; 32]),
    /// `keyformat=hex`: 64 hexadecimal digits.
    Hex(String),
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Key::Passphrase(_) => "Key::Passphrase(..)",
            Key::Raw(_) => "Key::Raw(..)",
            Key::Hex(_) => "Key::Hex(..)",
        })
    }
}

/// Most PBKDF2 iterations an image may ask for (OpenZFS defaults to
/// 350 000); a crafted count must not stall the reader.
const MAX_PBKDF2_ITERS: u64 = 20_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Ccm,
    Gcm,
}

fn suite(crypt: u64) -> Result<(Mode, usize)> {
    Ok(match crypt {
        3 => (Mode::Ccm, 16),
        4 => (Mode::Ccm, 24),
        5 => (Mode::Ccm, 32),
        6 => (Mode::Gcm, 16),
        7 => (Mode::Gcm, 24),
        8 => (Mode::Gcm, 32),
        other => {
            return Err(Error::Unsupported(format!("zfs: encryption suite {other}")));
        }
    })
}

/// Run the AEAD. With a tag the buffer is decrypted and authenticated
/// (`false` on a tag mismatch); without one only the keystream is applied.
fn run<C: BlockCipher>(
    cipher: C,
    mode: Mode,
    iv: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: Option<&[u8; 16]>,
) -> Result<bool> {
    let fail = |_| bad("encrypted block the cipher cannot process");
    match (mode, tag) {
        (Mode::Ccm, Some(tag)) => Ok(Ccm::<C, 16>::try_new(cipher)
            .map_err(fail)?
            .try_decrypt(iv, aad, buf, tag)
            .is_ok()),
        (Mode::Ccm, None) => Ccm::<C, 16>::try_new(cipher)
            .map_err(fail)?
            .try_encrypt(iv, &[], buf)
            .map(|_| true)
            .map_err(fail),
        (Mode::Gcm, Some(tag)) => Ok(Gcm::new(cipher).try_decrypt(iv, aad, buf, tag).is_ok()),
        (Mode::Gcm, None) => Gcm::new(cipher)
            .try_encrypt(iv, &[], buf)
            .map(|_| true)
            .map_err(fail),
    }
}

fn aead(
    mode: Mode,
    key: &[u8],
    iv: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: Option<&[u8; 16]>,
) -> Result<bool> {
    if let Ok(k) = <&[u8; 16]>::try_from(key) {
        run(Aes128::new(k), mode, iv, aad, buf, tag)
    } else if let Ok(k) = <&[u8; 24]>::try_from(key) {
        run(Aes192::new(k), mode, iv, aad, buf, tag)
    } else if let Ok(k) = <&[u8; 32]>::try_from(key) {
        run(Aes256::new(k), mode, iv, aad, buf, tag)
    } else {
        Err(bad("bad encryption key length"))
    }
}

/// What a dataset's crypto key object holds.
pub(crate) struct WrappedKey {
    pub suite: u64,
    pub guid: u64,
    pub version: u64,
    pub iv: Vec<u8>,
    pub mac: Vec<u8>,
    pub master: Vec<u8>,
    pub hmac: Vec<u8>,
    pub keyformat: u64,
    pub salt: u64,
    pub iters: u64,
}

/// An unwrapped dataset key.
pub(crate) struct DsKey {
    suite: u64,
    master: Vec<u8>,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        *o = (hi * 16 + lo) as u8;
    }
    Some(out)
}

impl WrappedKey {
    /// The 32-byte wrapping key a user key stands for, if its form fits
    /// this dataset's `keyformat`.
    fn wrapping_key(&self, key: &Key) -> Result<Option<[u8; 32]>> {
        const RAW: u64 = 1;
        const HEX: u64 = 2;
        const PASSPHRASE: u64 = 3;
        Ok(match key {
            Key::Raw(k) if matches!(self.keyformat, RAW | HEX) => Some(*k),
            Key::Hex(h) if matches!(self.keyformat, RAW | HEX) => hex32(h),
            Key::Passphrase(p) if self.keyformat == PASSPHRASE => {
                if self.iters == 0 || self.iters > MAX_PBKDF2_ITERS {
                    return Err(bad(&format!(
                        "PBKDF2 iteration count {} out of range",
                        self.iters
                    )));
                }
                let mut out = [0u8; 32];
                try_pbkdf2::<Sha1>(
                    p.as_bytes(),
                    &self.salt.to_le_bytes(),
                    self.iters as u32,
                    &mut out,
                )
                .map_err(|_| bad("PBKDF2 parameters"))?;
                Some(out)
            }
            _ => None,
        })
    }

    /// Try to unwrap the master key with `key`; `None` when the key is of
    /// the wrong kind or simply wrong.
    pub fn unwrap(&self, key: &Key) -> Result<Option<DsKey>> {
        let (mode, keylen) = suite(self.suite)?;
        let (Ok(iv), Ok(mac)) = (
            <&[u8; 12]>::try_from(self.iv.as_slice()),
            <&[u8; 16]>::try_from(self.mac.as_slice()),
        ) else {
            return Err(bad("malformed wrapped key"));
        };
        if self.master.len() < keylen || self.hmac.len() != 64 {
            return Err(bad("malformed wrapped key"));
        }
        let Some(wkey) = self.wrapping_key(key)? else {
            return Ok(None);
        };
        let mut aad = Vec::with_capacity(24);
        aad.extend_from_slice(&self.guid.to_le_bytes());
        if self.version != 0 {
            aad.extend_from_slice(&self.suite.to_le_bytes());
            aad.extend_from_slice(&self.version.to_le_bytes());
        }
        let mut buf = Vec::with_capacity(keylen + 64);
        buf.extend_from_slice(&self.master[..keylen]);
        buf.extend_from_slice(&self.hmac);
        if !aead(mode, &wkey, iv, &aad, &mut buf, Some(mac))? {
            return Ok(None);
        }
        buf.truncate(keylen);
        Ok(Some(DsKey {
            suite: self.suite,
            master: buf,
        }))
    }
}

const DNODE_SIZE: usize = 512;
const DNODE_CORE: usize = 64;
const BP_SIZE: usize = 128;
const FLAG_SPILL: u8 = 4;

/// The encrypted byte ranges of a dnode block: the bonus area of every
/// allocated dnode whose bonus type is an encrypted one.
fn dnode_regions(data: &[u8], en: En) -> Result<Vec<(usize, usize)>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + DNODE_SIZE <= data.len() {
        let d = &data[at..];
        let slots = usize::from(d[12]) + 1;
        let total = slots * DNODE_SIZE;
        if at + total > data.len() {
            return Err(bad("dnode overruns its block"));
        }
        let bonuslen = en.w16(&d[10..]);
        if d[0] != 0 && super::pool::ot_encrypted(d[4]) && bonuslen != 0 {
            let start = DNODE_CORE + usize::from(d[3]) * BP_SIZE;
            let end = if d[7] & FLAG_SPILL != 0 {
                total - BP_SIZE
            } else {
                total
            };
            if start >= end {
                return Err(bad("dnode without room for its bonus"));
            }
            out.push((at + start, at + end));
        }
        at += total;
    }
    Ok(out)
}

impl DsKey {
    /// Decrypt the on-disk bytes of the encrypted block `bp` points to.
    pub fn decrypt(&self, bp: &Bp, data: &mut [u8]) -> Result<()> {
        const DNODE: u8 = 10;
        const INTENT_LOG: u8 = 9;
        let (mode, keylen) = suite(self.suite)?;
        let en = bp.data_en();
        let salt = en.bytes64(bp.word(4));
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&en.bytes64(bp.word(5)));
        iv[8..].copy_from_slice(&en.bytes32((bp.word(11) >> 32) as u32));
        let mut mac = [0u8; 16];
        mac[..8].copy_from_slice(&en.bytes64(bp.word(14)));
        mac[8..].copy_from_slice(&en.bytes64(bp.word(15)));

        let mut key = [0u8; 32];
        try_hkdf::<Sha512>(&[], &self.master, &salt, &mut key[..keylen])
            .map_err(|_| bad("block key derivation"))?;
        let key = &key[..keylen];

        match bp.typ() {
            INTENT_LOG => Err(Error::Unsupported(
                "zfs: encrypted intent-log blocks are not read".into(),
            )),
            DNODE => {
                // Only the bonus areas are encrypted; they form one cipher
                // stream in block order. The authentication tag also covers
                // the plaintext dnode cores, which this reader does not
                // re-derive, so integrity rests on the block checksum.
                let regions = dnode_regions(data, en)?;
                let mut stream = Vec::new();
                for &(a, b) in &regions {
                    stream.extend_from_slice(&data[a..b]);
                }
                if stream.is_empty() {
                    return Ok(());
                }
                aead(mode, key, &iv, &[], &mut stream, None)?;
                let mut at = 0usize;
                for &(a, b) in &regions {
                    data[a..b].copy_from_slice(&stream[at..at + (b - a)]);
                    at += b - a;
                }
                Ok(())
            }
            _ => {
                if aead(mode, key, &iv, &[], data, Some(&mac))? {
                    Ok(())
                } else {
                    Err(bad("encrypted block failed authentication"))
                }
            }
        }
    }
}
