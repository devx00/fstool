//! Caller-supplied key material for FIT signature verification and
//! decryption, and its extraction from a U-Boot control device tree.
//!
//! `mkimage -K ctrl.dtb` writes public keys below `/signature` and
//! symmetric keys below `/cipher`:
//!
//! ```text
//! /signature/key-<hint>   required = "image" | "conf"
//!                         algo = "sha256,rsa2048"; key-name-hint
//!                         rsa,num-bits, rsa,modulus, rsa,exponent, ...
//!                         ecdsa,curve, ecdsa,x-point, ecdsa,y-point
//! /cipher/key-<algo>-<key hint>[-<iv hint>]   key, key-len, iv (optional)
//! ```

use super::fdt::{Fdt, SliceSource};
#[cfg(feature = "uboot-sig")]
use crate::Error;
use crate::Result;

/// Elliptic curve of an ECDSA key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    /// `prime256v1` / secp256r1, used by `ecdsa256`.
    P256,
    /// `secp384r1`, used by `ecdsa384`.
    P384,
    /// `secp521r1`, used by `ecdsa521`.
    P521,
}

impl EcCurve {
    /// Size in bytes of one coordinate (and of each signature half).
    pub fn coordinate_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "prime256v1" | "secp256r1" => Self::P256,
            "secp384r1" => Self::P384,
            "secp521r1" => Self::P521,
            _ => return None,
        })
    }
}

/// The numbers of a public key, big-endian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyMaterial {
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    },
    Ecdsa {
        curve: EcCurve,
        x: Vec<u8>,
        y: Vec<u8>,
    },
}

/// What a required key must have signed, as in the control device tree's
/// `required` property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Required {
    /// Every image must carry a signature made with this key.
    Image,
    /// Every image must be covered by a configuration signature made with
    /// this key.
    Conf,
}

/// How several keys required for configurations combine (`required-mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequiredMode {
    /// Every required key must verify (U-Boot's default).
    #[default]
    All,
    /// One verifying required key is enough.
    Any,
}

/// A public key for FIT signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// Matched against a signature node's `key-name-hint`; a mismatch only
    /// lowers the key's priority.
    pub name: String,
    /// `Some` makes verification with this key mandatory.
    pub required: Option<Required>,
    pub material: KeyMaterial,
}

impl PublicKey {
    /// An RSA key from its big-endian modulus and public exponent.
    pub fn rsa(name: &str, modulus: &[u8], exponent: &[u8]) -> Self {
        Self {
            name: name.into(),
            required: None,
            material: KeyMaterial::Rsa {
                modulus: modulus.to_vec(),
                exponent: exponent.to_vec(),
            },
        }
    }

    /// An ECDSA key from its big-endian affine coordinates.
    pub fn ecdsa(name: &str, curve: EcCurve, x: &[u8], y: &[u8]) -> Self {
        Self {
            name: name.into(),
            required: None,
            material: KeyMaterial::Ecdsa {
                curve,
                x: x.to_vec(),
                y: y.to_vec(),
            },
        }
    }

    /// Mark the key as required (or not).
    pub fn with_required(mut self, required: Option<Required>) -> Self {
        self.required = required;
        self
    }

    /// An RSA key from a DER `SubjectPublicKeyInfo`.
    #[cfg(feature = "uboot-sig")]
    pub fn rsa_from_spki_der(name: &str, der: &[u8]) -> Result<Self> {
        let key = purecrypto::rsa::BoxedRsaPublicKey::from_spki_der(der)
            .map_err(|_| Error::InvalidArgument("uboot: not an RSA public key".into()))?;
        let len = key.modulus().bit_len().div_ceil(8);
        let e_len = key.exponent().bit_len().div_ceil(8).max(1);
        Ok(Self::rsa(
            name,
            &key.modulus().to_be_bytes(len),
            &key.exponent().to_be_bytes(e_len),
        ))
    }

    /// An RSA key from a PEM `PUBLIC KEY` block.
    #[cfg(feature = "uboot-sig")]
    pub fn rsa_from_spki_pem(name: &str, pem: &str) -> Result<Self> {
        let der = purecrypto::der::pem_decode(pem, "PUBLIC KEY")
            .map_err(|_| Error::InvalidArgument("uboot: not a PEM PUBLIC KEY block".into()))?;
        Self::rsa_from_spki_der(name, &der)
    }
}

/// A symmetric key for a FIT `cipher` node (AES-CBC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherKey {
    /// Matched against the cipher node's `key-name-hint`.
    pub name: String,
    /// 16, 24 or 32 bytes for aes128, aes192 and aes256.
    pub key: Vec<u8>,
    /// Matched against the cipher node's `iv-name-hint`.
    pub iv_name: Option<String>,
    /// Used when the cipher node stores no `iv` of its own.
    pub iv: Option<Vec<u8>>,
    /// Name of the control device tree node the key came from; when set it
    /// is compared with `key-<algo>-<key hint>[-<iv hint>]` instead of `name`.
    pub control_node: Option<String>,
}

impl CipherKey {
    /// A key identified by its `key-name-hint`.
    pub fn new(name: &str, key: &[u8]) -> Self {
        Self {
            name: name.into(),
            key: key.to_vec(),
            iv_name: None,
            iv: None,
            control_node: None,
        }
    }

    /// Attach the IV that an `iv-name-hint` refers to.
    pub fn with_iv(mut self, iv_name: &str, iv: &[u8]) -> Self {
        self.iv_name = Some(iv_name.into());
        self.iv = Some(iv.to_vec());
        self
    }

    /// Whether this key answers a cipher node's hints.
    pub(crate) fn matches(&self, algo: &str, key_hint: &str, iv_hint: Option<&str>) -> bool {
        match &self.control_node {
            Some(node) => {
                let plain = format!("key-{algo}-{key_hint}");
                match iv_hint {
                    Some(iv) => *node == format!("{plain}-{iv}") || *node == plain,
                    None => *node == plain,
                }
            }
            None => self.name == key_hint,
        }
    }
}

/// Keys found in a U-Boot control device tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControlKeys {
    /// Public keys below `/signature`, with their `required` setting.
    pub keys: Vec<PublicKey>,
    /// `/signature/required-mode`.
    pub required_mode: RequiredMode,
    /// Symmetric keys below `/cipher`.
    pub cipher_keys: Vec<CipherKey>,
}

impl ControlKeys {
    /// Read the keys `mkimage -K` stored in a control device tree blob.
    /// Key nodes this reader cannot interpret are skipped.
    pub fn from_fdt(dtb: &[u8]) -> Result<Self> {
        let fdt = Fdt::parse(&mut SliceSource(dtb), 0)?;
        let mut out = Self::default();
        if let Some(sig) = fdt.child(0, "signature") {
            if fdt.string(sig, "required-mode").as_deref() == Some("any") {
                out.required_mode = RequiredMode::Any;
            }
            for &node in fdt.children(sig) {
                let material = if let Some(modulus) = fdt.bytes(node, "rsa,modulus") {
                    KeyMaterial::Rsa {
                        modulus: modulus.to_vec(),
                        exponent: fdt
                            .bytes(node, "rsa,exponent")
                            .map_or_else(|| vec![1, 0, 1], <[u8]>::to_vec),
                    }
                } else if let (Some(curve), Some(x), Some(y)) = (
                    fdt.string(node, "ecdsa,curve")
                        .and_then(|c| EcCurve::from_name(&c)),
                    fdt.bytes(node, "ecdsa,x-point"),
                    fdt.bytes(node, "ecdsa,y-point"),
                ) {
                    KeyMaterial::Ecdsa {
                        curve,
                        x: x.to_vec(),
                        y: y.to_vec(),
                    }
                } else {
                    continue;
                };
                let name = fdt.string(node, "key-name-hint").unwrap_or_else(|| {
                    let n = fdt.name(node);
                    n.strip_prefix("key-").unwrap_or(n).to_string()
                });
                let required = match fdt.string(node, "required").as_deref() {
                    Some("image") => Some(Required::Image),
                    Some("conf") => Some(Required::Conf),
                    _ => None,
                };
                out.keys.push(PublicKey {
                    name,
                    required,
                    material,
                });
            }
        }
        if let Some(cipher) = fdt.child(0, "cipher") {
            for &node in fdt.children(cipher) {
                let Some(key) = fdt.bytes(node, "key") else {
                    continue;
                };
                let node_name = fdt.name(node).to_string();
                out.cipher_keys.push(CipherKey {
                    name: node_name.clone(),
                    key: key.to_vec(),
                    iv_name: None,
                    iv: fdt.bytes(node, "iv").map(<[u8]>::to_vec),
                    control_node: Some(node_name),
                });
            }
        }
        Ok(out)
    }
}
