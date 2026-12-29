//! Btrfs metadata checksums: CRC32C, xxHash64, SHA-256 and BLAKE2b-256.

use super::{le64, unsupported};
use crate::Result;

/// Checksum algorithm named by the superblock's `csum_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checksum {
    /// CRC-32C, four bytes.
    Crc32c,
    /// xxHash64, eight bytes.
    XxHash64,
    /// SHA-256, 32 bytes.
    Sha256,
    /// BLAKE2b-256, 32 bytes.
    Blake2b,
}

impl Checksum {
    pub(super) fn from_type(kind: u16) -> Result<Self> {
        match kind {
            0 => Ok(Self::Crc32c),
            1 => Ok(Self::XxHash64),
            2 => Ok(Self::Sha256),
            3 => Ok(Self::Blake2b),
            _ => Err(unsupported("unknown checksum type")),
        }
    }

    /// Whether `block[..32]` holds the checksum of `block[32..]`.
    pub(super) fn verify(self, block: &[u8]) -> bool {
        let (Some(stored), Some(body)) = (block.get(..32), block.get(32..)) else {
            return false;
        };
        match self {
            Self::Crc32c => stored[..4] == crate::crc::crc32c(body).to_le_bytes(),
            Self::XxHash64 => stored[..8] == xxh64(body).to_le_bytes(),
            Self::Sha256 => *stored == purecrypto::hash::sha256(body),
            Self::Blake2b => *stored == purecrypto::hash::blake2b256(body),
        }
    }

    /// Btrfs data checksum size.
    pub(super) fn size(self) -> usize {
        match self {
            Self::Crc32c => 4,
            Self::XxHash64 => 8,
            Self::Sha256 | Self::Blake2b => 32,
        }
    }

    pub(super) fn data_matches(self, expected: &[u8], data: &[u8]) -> bool {
        match self {
            Self::Crc32c => expected == crate::crc::crc32c(data).to_le_bytes(),
            Self::XxHash64 => expected == xxh64(data).to_le_bytes(),
            Self::Sha256 => expected == purecrypto::hash::sha256(data),
            Self::Blake2b => expected == purecrypto::hash::blake2b256(data),
        }
    }
}

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

fn merge(hash: u64, value: u64) -> u64 {
    (hash ^ round(0, value)).wrapping_mul(P1).wrapping_add(P4)
}

/// xxHash64 with seed zero, as Btrfs stores it.
pub(super) fn xxh64(data: &[u8]) -> u64 {
    let (stripes, mut tail) = data.as_chunks::<32>();
    let mut hash = if stripes.is_empty() {
        P5
    } else {
        let mut v = [P1.wrapping_add(P2), P2, 0, 0u64.wrapping_sub(P1)];
        for stripe in stripes {
            for (i, acc) in v.iter_mut().enumerate() {
                *acc = round(*acc, le64(stripe, i * 8));
            }
        }
        let mut hash = v[0]
            .rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18));
        for acc in v {
            hash = merge(hash, acc);
        }
        hash
    };
    hash = hash.wrapping_add(data.len() as u64);
    while let Some((word, rest)) = tail.split_first_chunk::<8>() {
        hash = (hash ^ round(0, u64::from_le_bytes(*word)))
            .rotate_left(27)
            .wrapping_mul(P1)
            .wrapping_add(P4);
        tail = rest;
    }
    if let Some((word, rest)) = tail.split_first_chunk::<4>() {
        hash = (hash ^ u64::from(u32::from_le_bytes(*word)).wrapping_mul(P1))
            .rotate_left(23)
            .wrapping_mul(P2)
            .wrapping_add(P3);
        tail = rest;
    }
    for &byte in tail {
        hash = (hash ^ u64::from(byte).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(P3);
    hash ^ (hash >> 32)
}

#[cfg(test)]
mod tests {
    use super::xxh64;

    // Reference vectors from the xxHash specification (seed 0).
    #[test]
    fn xxh64_reference_vectors() {
        assert_eq!(xxh64(b""), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh64(b"a"), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxh64(b"abc"), 0x44BC_2CF5_AD77_0999);
        assert_eq!(
            xxh64(b"Nobody inspects the spammish repetition"),
            0xFBCE_A83C_8A37_8BF1
        );
        // Longer than one 32-byte stripe plus every tail width.
        assert_eq!(
            xxh64(b"The quick brown fox jumps over the lazy dog"),
            0x0B24_2D36_1FDA_71BC
        );
    }
}
