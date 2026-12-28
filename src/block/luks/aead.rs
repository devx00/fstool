//! Authenticated sector encryption — what a LUKS2 `--integrity` volume
//! runs on top of its [`super::integrity`] tag store.
//!
//! dm-crypt authenticates each sector on its own. The associated data is
//! the sector number and the IV, and the per-sector metadata dm-integrity
//! keeps is the authentication tag followed (for a `random` IV, which
//! cannot be recomputed) by the IV itself:
//!
//! ```text
//!   AAD  = sector (u64 LE, in 512-byte units) ‖ IV
//!   tag area per sector = auth tag ‖ [stored IV]
//! ```
//!
//! The LUKS2 segment names the scheme with its `encryption` string and
//! its `integrity.type`, which cryptsetup turns into a kernel crypto API
//! name:
//!
//! | `encryption`        | `integrity.type` | kernel AEAD                          | tag area |
//! |---------------------|------------------|--------------------------------------|----------|
//! | `aes-gcm-random`    | `aead`           | `gcm(aes)`                           | 16 + 12  |
//! | `aes-ccm-random`    | `aead`           | `rfc4309(ccm(aes))`                  | 16 + 8   |
//! | `aegis128-random`   | `aead`           | `aegis128`                           | 16 + 16  |
//! | `chacha20-random`   | `poly1305`       | `rfc7539(chacha20,poly1305)`         | 16 + 12  |
//! | `aes-xts-plain64`   | `hmac(sha256)`   | `authenc(hmac(sha256),xts(aes))`     | 32       |
//! | `aes-xts-random`    | `hmac(sha256)`   | same, random IV                      | 32 + 16  |
//! | `aes-xts-random`    | `none`           | `xts(aes)`, IV stored, no tag        | 16       |
//!
//! `authenc` is encrypt-then-MAC: `HMAC(mac_key, AAD ‖ ciphertext)`, with
//! the MAC key taken from the *end* of the volume key. Any cipher and
//! mode [`super::crypt`] implements can sit under it, with `hmac(<hash>)`
//! for any hash. With an `essiv` IV the kernel authenticates the
//! *encrypted* IV.

use purecrypto::cipher::{
    Aegis128, Aes128, Aes192, Aes256, Aria128, Aria192, Aria256, BlockCipher, Camellia128,
    Camellia192, Camellia256, Ccm, ChaCha20Poly1305, Gcm, Sm4,
};
use purecrypto::hash::HashAlgorithm;

use super::ciphers::{Cast6, Serpent, Twofish};
use super::crypt::{CipherSpec, SectorCipher};
use super::hash;
use super::v1::constant_time_eq;
use crate::Result;

/// An AEAD with a 16-byte tag, opened in place.
trait Open: Send + Sync {
    /// Verify and decrypt; `false` when the tag does not match.
    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; 16]) -> bool;
}

impl<C: BlockCipher + Send + Sync> Open for Gcm<C> {
    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; 16]) -> bool {
        self.try_decrypt(nonce, aad, buf, tag).is_ok()
    }
}

impl<C: BlockCipher + Send + Sync> Open for Ccm<C, 16> {
    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; 16]) -> bool {
        self.try_decrypt(nonce, aad, buf, tag).is_ok()
    }
}

impl Open for ChaCha20Poly1305 {
    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; 16]) -> bool {
        match <&[u8; 12]>::try_from(nonce) {
            Ok(n) => self.try_decrypt(n, aad, buf, tag).is_ok(),
            Err(_) => false,
        }
    }
}

impl Open for Aegis128 {
    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; 16]) -> bool {
        match <&[u8; 16]>::try_from(nonce) {
            Ok(n) => self.decrypt(n, aad, buf, tag).is_ok(),
            Err(_) => false,
        }
    }
}

/// Which wrapper goes around the block cipher.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wrap {
    Gcm,
    Ccm,
}

/// Build `gcm(<cipher>)` or `ccm(<cipher>)` for any 128-bit block cipher.
fn block_aead(wrap: Wrap, cipher: &str, key: &[u8]) -> Result<Box<dyn Open>> {
    fn arr<const N: usize>(key: &[u8]) -> Option<&[u8; N]> {
        key.try_into().ok()
    }
    macro_rules! make {
        ($ty:ty) => {
            match arr(key) {
                Some(k) => {
                    let c = <$ty>::new(k);
                    match wrap {
                        Wrap::Gcm => Some(Box::new(Gcm::new(c)) as Box<dyn Open>),
                        Wrap::Ccm => Ccm::<_, 16>::try_new(c)
                            .ok()
                            .map(|c| Box::new(c) as Box<dyn Open>),
                    }
                }
                None => None,
            }
        };
    }
    let aead = match (cipher, key.len()) {
        ("aes", 16) => make!(Aes128),
        ("aes", 24) => make!(Aes192),
        ("aes", 32) => make!(Aes256),
        ("camellia", 16) => make!(Camellia128),
        ("camellia", 24) => make!(Camellia192),
        ("camellia", 32) => make!(Camellia256),
        ("aria", 16) => make!(Aria128),
        ("aria", 24) => make!(Aria192),
        ("aria", 32) => make!(Aria256),
        ("sm4", 16) => make!(Sm4),
        ("serpent", 16) => make!(Serpent<16>),
        ("serpent", 24) => make!(Serpent<24>),
        ("serpent", 32) => make!(Serpent<32>),
        ("twofish", 16) => make!(Twofish<16>),
        ("twofish", 24) => make!(Twofish<24>),
        ("twofish", 32) => make!(Twofish<32>),
        ("cast6", 16) => make!(Cast6<16>),
        ("cast6", 24) => make!(Cast6<24>),
        ("cast6", 32) => make!(Cast6<32>),
        _ => None,
    };
    aead.ok_or_else(|| {
        crate::Error::Unsupported(format!(
            "luks2: no authenticated mode for cipher `{cipher}` with a {}-byte key",
            key.len()
        ))
    })
}

enum Kind {
    /// A native AEAD: 16-byte tag, IV stored behind it.
    Aead {
        aead: Box<dyn Open>,
        /// Fixed nonce prefix (`rfc4309`'s 3-byte salt).
        salt: Vec<u8>,
        /// Whether the stored IV is part of the associated data
        /// (`rfc4309` strips it).
        iv_in_aad: bool,
    },
    /// `authenc(hmac(..), ..)`, or a bare cipher with a stored IV.
    Authenc {
        cipher: SectorCipher,
        mac: Option<(HashAlgorithm, Vec<u8>)>,
    },
}

/// A keyed authenticated sector cipher.
pub(crate) struct AeadCipher {
    kind: Kind,
    /// Authentication tag bytes per sector.
    auth_bytes: usize,
    /// IV bytes stored behind the tag (0 when the IV is computed).
    stored_iv_bytes: usize,
    sector_size: u32,
    description: String,
}

impl std::fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadCipher")
            .field("spec", &self.description)
            .field("sector_size", &self.sector_size)
            .finish()
    }
}

impl Drop for AeadCipher {
    fn drop(&mut self) {
        if let Kind::Authenc {
            mac: Some((_, key)),
            ..
        } = &mut self.kind
        {
            key.fill(0);
        }
    }
}

impl AeadCipher {
    /// Key the scheme a LUKS2 segment describes. `integrity` is the
    /// segment's `integrity.type`, `integrity_key_bytes` its optional
    /// `integrity.key_size`; `key` is the whole volume key.
    pub(crate) fn new(
        encryption: &str,
        integrity: &str,
        integrity_key_bytes: Option<usize>,
        key: &[u8],
        sector_size: u32,
    ) -> Result<Self> {
        let description = format!("{encryption} + {integrity}");
        let unsupported = || {
            crate::Error::Unsupported(format!(
                "luks2: integrity scheme `{description}` is not implemented"
            ))
        };
        let bad_key = || {
            crate::Error::InvalidImage(format!(
                "luks2: a {}-byte key does not fit `{description}`",
                key.len()
            ))
        };
        if !sector_size.is_power_of_two() || sector_size < 512 {
            return Err(crate::Error::InvalidImage(format!(
                "luks2: sector size {sector_size} is not a power of two ≥ 512"
            )));
        }
        let random = encryption.ends_with("-random");
        let mut parts = encryption.split('-');
        let cipher = parts.next().unwrap_or("");
        let second = parts.next().unwrap_or("");
        let has_mode = parts.next().is_some();
        let mode = if has_mode { second } else { "" };

        let (kind, auth_bytes, stored_iv_bytes) = match integrity {
            "aead" if !random => return Err(unsupported()),
            "aead" => match (cipher, mode) {
                (c, "gcm") => (
                    Kind::Aead {
                        aead: block_aead(Wrap::Gcm, c, key)?,
                        salt: Vec::new(),
                        iv_in_aad: true,
                    },
                    16,
                    12,
                ),
                (c, "ccm") => {
                    // rfc4309: the last three key bytes are a nonce salt
                    // and the 8-byte IV is not authenticated.
                    let split = key.len().checked_sub(3).ok_or_else(bad_key)?;
                    let (k, salt) = key.split_at(split);
                    (
                        Kind::Aead {
                            aead: block_aead(Wrap::Ccm, c, k)?,
                            salt: salt.to_vec(),
                            iv_in_aad: false,
                        },
                        16,
                        8,
                    )
                }
                ("aegis128", "") => {
                    let k: &[u8; 16] = key.try_into().map_err(|_| bad_key())?;
                    (
                        Kind::Aead {
                            aead: Box::new(Aegis128::new(k)),
                            salt: Vec::new(),
                            iv_in_aad: true,
                        },
                        16,
                        16,
                    )
                }
                _ => return Err(unsupported()),
            },
            "poly1305" => {
                if cipher != "chacha20" || has_mode || !random {
                    return Err(unsupported());
                }
                let k: &[u8; 32] = key.try_into().map_err(|_| bad_key())?;
                (
                    Kind::Aead {
                        aead: Box::new(ChaCha20Poly1305::new(k)),
                        salt: Vec::new(),
                        iv_in_aad: true,
                    },
                    16,
                    12,
                )
            }
            other => {
                let mac_alg = match other {
                    "none" => None,
                    _ => {
                        let name = other
                            .strip_prefix("hmac(")
                            .and_then(|s| s.strip_suffix(')'))
                            .ok_or_else(unsupported)?;
                        Some(hash::parse(name)?)
                    }
                };
                let mac_key_bytes = match mac_alg {
                    Some(alg) => integrity_key_bytes.unwrap_or(alg.output_len()),
                    None => 0,
                };
                let split = key
                    .len()
                    .checked_sub(mac_key_bytes)
                    .filter(|&n| n > 0)
                    .ok_or_else(bad_key)?;
                let (crypt_key, mac_key) = key.split_at(split);
                // A random IV comes from the tag area; the generator the
                // engine is built with is then never consulted.
                let spec = match encryption.strip_suffix("-random") {
                    Some(base) => CipherSpec::parse(&format!("{base}-null"), crypt_key.len())?,
                    None => CipherSpec::parse(encryption, crypt_key.len())?,
                };
                let cipher = SectorCipher::new(spec, crypt_key, sector_size)?;
                let stored = if random { cipher.iv512(0).len() } else { 0 };
                if mac_alg.is_none() && stored == 0 {
                    // Nothing authenticated and nothing stored: not an
                    // integrity scheme at all.
                    return Err(unsupported());
                }
                (
                    Kind::Authenc {
                        cipher,
                        mac: mac_alg.map(|a| (a, mac_key.to_vec())),
                    },
                    mac_alg.map_or(0, |a| a.output_len()),
                    stored,
                )
            }
        };
        Ok(Self {
            kind,
            auth_bytes,
            stored_iv_bytes,
            sector_size,
            description,
        })
    }

    /// Bytes of metadata dm-integrity must hold per sector.
    pub(crate) fn tag_bytes(&self) -> usize {
        self.auth_bytes + self.stored_iv_bytes
    }

    pub(crate) fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Verify and decrypt one sector in place. `iv_sector` is its number
    /// in 512-byte units from the start of the data; `tag` is its
    /// [`tag_bytes`](Self::tag_bytes) of integrity metadata. `false` when
    /// authentication fails (the data is then unspecified).
    pub(crate) fn open_sector(&self, iv_sector: u64, data: &mut [u8], tag: &[u8]) -> bool {
        if tag.len() != self.tag_bytes() || data.len() != self.sector_size as usize {
            return false;
        }
        let (auth, stored_iv) = tag.split_at(self.auth_bytes);
        // sector ‖ IV, at most 8 + 32 bytes.
        let mut aad = [0u8; 40];
        aad[..8].copy_from_slice(&iv_sector.to_le_bytes());
        match &self.kind {
            Kind::Aead {
                aead,
                salt,
                iv_in_aad,
            } => {
                let mut nonce = [0u8; 32];
                let n = salt.len() + stored_iv.len();
                if n > nonce.len() {
                    return false;
                }
                nonce[..salt.len()].copy_from_slice(salt);
                nonce[salt.len()..n].copy_from_slice(stored_iv);
                let aad_len = if *iv_in_aad {
                    aad[8..8 + stored_iv.len()].copy_from_slice(stored_iv);
                    8 + stored_iv.len()
                } else {
                    8
                };
                let Ok(auth) = <&[u8; 16]>::try_from(auth) else {
                    return false;
                };
                aead.open(&nonce[..n], &aad[..aad_len], data, auth)
            }
            Kind::Authenc { cipher, mac } => {
                let computed;
                let iv: &[u8] = if self.stored_iv_bytes > 0 {
                    stored_iv
                } else {
                    computed = cipher.iv512(iv_sector);
                    &computed
                };
                if let Some((alg, key)) = mac {
                    aad[8..8 + iv.len()].copy_from_slice(iv);
                    if !hmac_matches(*alg, key, &aad[..8 + iv.len()], data, auth) {
                        return false;
                    }
                }
                if self.stored_iv_bytes > 0 {
                    cipher.decrypt_with_iv(iv_sector, iv, data);
                } else if cipher.decrypt_iv512(iv_sector, data).is_err() {
                    return false;
                }
                true
            }
        }
    }
}

/// `HMAC-alg(key, a ‖ b) == want`, without an early exit.
fn hmac_matches(alg: HashAlgorithm, key: &[u8], a: &[u8], b: &[u8], want: &[u8]) -> bool {
    purecrypto::dispatch_digest!(
        alg,
        |D| {
            let mut h = purecrypto::hash::Hmac::<D>::new(key);
            h.update(a);
            h.update(b);
            constant_time_eq(h.finalize().as_ref(), want)
        },
        _ => false
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_schemes_it_cannot_drive() {
        let key = [1u8; 64];
        for (enc, integ, n) in [
            ("aes-gcm-plain64", "aead", 32),
            ("aes-xts-plain64", "cmac(aes)", 64),
            ("aes-xts-plain64", "none", 64),
            ("chacha20-plain64", "poly1305", 32),
            ("aegis256-random", "aead", 32),
        ] {
            let err = AeadCipher::new(enc, integ, None, &key[..n], 512).unwrap_err();
            assert!(
                matches!(err, crate::Error::Unsupported(_)),
                "{enc}/{integ}: {err}"
            );
        }
        // The MAC key must leave room for a cipher key.
        assert!(AeadCipher::new("aes-xts-plain64", "hmac(sha256)", None, &key[..32], 512).is_err());
        assert!(AeadCipher::new("aes-gcm-random", "aead", None, &key[..20], 512).is_err());
    }

    #[test]
    fn tag_sizes_match_what_cryptsetup_formats() {
        let key = [1u8; 96];
        for (enc, integ, n, want) in [
            ("aes-gcm-random", "aead", 32, 28),
            ("aes-ccm-random", "aead", 19, 24),
            ("aegis128-random", "aead", 16, 32),
            ("chacha20-random", "poly1305", 32, 28),
            ("aes-xts-plain64", "hmac(sha256)", 96, 32),
            ("aes-xts-plain64", "hmac(sha512)", 96, 64),
            ("aes-xts-random", "hmac(sha1)", 52, 36),
            ("aes-xts-random", "none", 64, 16),
        ] {
            let c = AeadCipher::new(enc, integ, None, &key[..n], 512).unwrap();
            assert_eq!(c.tag_bytes(), want, "{enc}/{integ}");
        }
    }
}
