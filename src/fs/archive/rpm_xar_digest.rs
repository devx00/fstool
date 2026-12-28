//! Streaming digests for the `rpm` and `xar` readers (included by both as
//! a private submodule).

// Each including reader uses its own subset of this file.
#![allow(dead_code)]

use purecrypto::hash::{Digest, Md5, Sha1, Sha3_256, Sha3_512, Sha224, Sha256, Sha384, Sha512};

#[derive(Clone)]
pub(super) enum Hasher {
    Md5(Md5),
    Sha1(Sha1),
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha3_256(Box<Sha3_256>),
    Sha3_512(Box<Sha3_512>),
}

impl Hasher {
    /// By the names xar uses (`sha1`, `SHA256`, ...), case-insensitively.
    pub(super) fn by_name(name: &str) -> Option<Hasher> {
        Some(match name.trim().to_ascii_lowercase().as_str() {
            "md5" => Hasher::Md5(Md5::new()),
            "sha1" | "sha-1" => Hasher::Sha1(Sha1::new()),
            "sha224" | "sha-224" => Hasher::Sha224(Sha224::new()),
            "sha256" | "sha-256" => Hasher::Sha256(Sha256::new()),
            "sha384" | "sha-384" => Hasher::Sha384(Sha384::new()),
            "sha512" | "sha-512" => Hasher::Sha512(Sha512::new()),
            _ => return None,
        })
    }

    /// By OpenPGP hash algorithm number (RFC 4880 §9.4 plus RFC 9580), as
    /// used by RPM's `FILEDIGESTALGO`.
    pub(super) fn by_pgp_id(id: u32) -> Option<Hasher> {
        Some(match id {
            1 => Hasher::Md5(Md5::new()),
            2 => Hasher::Sha1(Sha1::new()),
            8 => Hasher::Sha256(Sha256::new()),
            9 => Hasher::Sha384(Sha384::new()),
            10 => Hasher::Sha512(Sha512::new()),
            11 => Hasher::Sha224(Sha224::new()),
            12 => Hasher::Sha3_256(Box::new(Sha3_256::new())),
            14 => Hasher::Sha3_512(Box::new(Sha3_512::new())),
            _ => return None,
        })
    }

    pub(super) fn sha3_256() -> Hasher {
        Hasher::Sha3_256(Box::new(Sha3_256::new()))
    }

    pub(super) fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Md5(h) => h.update(data),
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha224(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha384(h) => h.update(data),
            Hasher::Sha512(h) => h.update(data),
            Hasher::Sha3_256(h) => h.update(data),
            Hasher::Sha3_512(h) => h.update(data),
        }
    }

    pub(super) fn finish(self) -> Vec<u8> {
        match self {
            Hasher::Md5(h) => h.finalize().as_ref().to_vec(),
            Hasher::Sha1(h) => h.finalize().as_ref().to_vec(),
            Hasher::Sha224(h) => h.finalize().as_ref().to_vec(),
            Hasher::Sha256(h) => h.finalize().as_ref().to_vec(),
            Hasher::Sha384(h) => h.finalize().as_ref().to_vec(),
            Hasher::Sha512(h) => h.finalize().as_ref().to_vec(),
            Hasher::Sha3_256(h) => h.finalize().as_ref().to_vec(),
            Hasher::Sha3_512(h) => h.finalize().as_ref().to_vec(),
        }
    }
}

/// Decode a hex digest; `None` when it is not hex of even length.
pub(super) fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks_exact(2)
        .map(|p| {
            let hi = char::from(p[0]).to_digit(16)?;
            let lo = char::from(p[1]).to_digit(16)?;
            Some((hi << 4 | lo) as u8)
        })
        .collect()
}
