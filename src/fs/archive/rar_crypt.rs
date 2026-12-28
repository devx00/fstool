//! RAR encryption and checksums: the three legacy stream/block ciphers
//! (RAR 1.3, 1.5, 2.0), the RAR 3.x SHA-1 key derivation with AES-128-CBC,
//! the RAR 5 PBKDF2-HMAC-SHA256 derivation with AES-256-CBC, and BLAKE2sp.
//!
//! AES, HMAC and SHA-256 come from `purecrypto` behind the `rar-aes`
//! feature. The legacy ciphers, the RAR-flavoured SHA-1 (whose historic
//! quirk no general SHA-1 reproduces) and BLAKE2sp (purecrypto's BLAKE2s
//! exposes no tree parameters) are implemented here.

use crate::{Error, Result};

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC_TAB: [u32; 256] = crc_table();

#[inline]
fn crc_tab(i: u32) -> u32 {
    CRC_TAB[(i & 0xFF) as usize]
}

// ───────────────────────────── RAR 1.3 ─────────────────────────────

pub(super) struct Rar13 {
    key: [u8; 3],
}

impl Rar13 {
    pub(super) fn new(password: &[u8]) -> Self {
        let mut key = [0u8; 3];
        for &p in password {
            key[0] = key[0].wrapping_add(p);
            key[1] ^= p;
            key[2] = key[2].wrapping_add(p).rotate_left(1);
        }
        Self { key }
    }

    fn decrypt(&mut self, data: &mut [u8]) {
        for b in data {
            self.key[1] = self.key[1].wrapping_add(self.key[2]);
            self.key[0] = self.key[0].wrapping_add(self.key[1]);
            *b = b.wrapping_sub(self.key[0]);
        }
    }
}

// ───────────────────────────── RAR 1.5 ─────────────────────────────

pub(super) struct Rar15 {
    key: [u16; 4],
}

impl Rar15 {
    pub(super) fn new(password: &[u8]) -> Self {
        // The raw (not finalised) CRC-32 register over the password.
        let mut crc = 0xFFFF_FFFFu32;
        for &p in password {
            crc = crc_tab(crc ^ p as u32) ^ (crc >> 8);
        }
        let mut key = [crc as u16, (crc >> 16) as u16, 0, 0];
        for &p in password {
            let t = crc_tab(p as u32);
            key[2] ^= p as u16 ^ t as u16;
            key[3] = key[3].wrapping_add(p as u16).wrapping_add((t >> 16) as u16);
        }
        Self { key }
    }

    fn decrypt(&mut self, data: &mut [u8]) {
        let k = &mut self.key;
        for b in data {
            k[0] = k[0].wrapping_add(0x1234);
            let t = crc_tab(((k[0] & 0x1FE) >> 1) as u32);
            k[1] ^= t as u16;
            k[2] = k[2].wrapping_sub((t >> 16) as u16);
            k[0] ^= k[2];
            k[3] = k[3].rotate_right(1) ^ k[1];
            k[3] = k[3].rotate_right(1);
            k[0] ^= k[3];
            *b ^= (k[0] >> 8) as u8;
        }
    }
}

// ───────────────────────────── RAR 2.0 ─────────────────────────────

/// Initial substitution box of the RAR 2.0 block cipher (a format
/// constant).
static RAR20_SBOX: [u8; 256] = [
    215, 19, 149, 35, 73, 197, 192, 205, 249, 28, 16, 119, 48, 221, 2, 42, 232, 1, 177, 233, 14,
    88, 219, 25, 223, 195, 244, 90, 87, 239, 153, 137, 255, 199, 147, 70, 92, 66, 246, 13, 216, 40,
    62, 29, 217, 230, 86, 6, 71, 24, 171, 196, 101, 113, 218, 123, 93, 91, 163, 178, 202, 67, 44,
    235, 107, 250, 75, 234, 49, 167, 125, 211, 83, 114, 157, 144, 32, 193, 143, 36, 158, 124, 247,
    187, 89, 214, 141, 47, 121, 228, 61, 130, 213, 194, 174, 251, 97, 110, 54, 229, 115, 57, 152,
    94, 105, 243, 212, 55, 209, 245, 63, 11, 164, 200, 31, 156, 81, 176, 227, 21, 76, 99, 139, 188,
    127, 17, 248, 51, 207, 120, 189, 210, 8, 226, 41, 72, 183, 203, 135, 165, 166, 60, 98, 7, 122,
    38, 155, 170, 69, 172, 252, 238, 39, 134, 59, 128, 236, 27, 240, 80, 131, 3, 85, 206, 145, 79,
    154, 142, 159, 220, 201, 133, 74, 64, 20, 129, 224, 185, 138, 103, 173, 182, 43, 34, 254, 82,
    198, 151, 231, 180, 58, 10, 118, 26, 102, 12, 50, 132, 22, 191, 136, 111, 162, 179, 45, 4, 148,
    108, 161, 56, 78, 126, 242, 222, 15, 175, 146, 23, 33, 241, 181, 190, 77, 225, 0, 46, 169, 186,
    68, 95, 237, 65, 53, 208, 253, 168, 9, 18, 100, 52, 116, 184, 160, 96, 109, 37, 30, 106, 140,
    104, 150, 5, 204, 117, 112, 84,
];

const RAR20_ROUNDS: u32 = 32;

pub(super) struct Rar20 {
    key: [u32; 4],
    sbox: [u8; 256],
}

impl Rar20 {
    pub(super) fn new(password: &[u8]) -> Self {
        let mut c = Self {
            key: [0xD3A3_B879, 0x3F6D_12F7, 0x7515_A235, 0xA4E7_F123],
            sbox: RAR20_SBOX,
        };
        let mut psw = [0u8; 128];
        let len = password.len().min(127);
        psw[..len].copy_from_slice(&password[..len]);
        for j in 0..256u32 {
            let mut i = 0usize;
            while i < len {
                let mut n1 = crc_tab((psw[i] as u32).wrapping_sub(j)) & 0xFF;
                let n2 = crc_tab((psw[i + 1] as u32).wrapping_add(j)) & 0xFF;
                let mut k = 1u32;
                while n1 != n2 {
                    let other = (n1 + i as u32 + k) & 0xFF;
                    c.sbox.swap(n1 as usize, other as usize);
                    n1 = (n1 + 1) & 0xFF;
                    k += 1;
                }
                i += 2;
            }
        }
        let mut i = 0usize;
        while i < len {
            let mut block = [0u8; 16];
            block.copy_from_slice(&psw[i..i + 16]);
            c.crypt_block(&mut block, true);
            i += 16;
        }
        c
    }

    fn subst(&self, t: u32) -> u32 {
        let s = &self.sbox;
        s[(t & 0xFF) as usize] as u32
            | (s[((t >> 8) & 0xFF) as usize] as u32) << 8
            | (s[((t >> 16) & 0xFF) as usize] as u32) << 16
            | (s[(t >> 24) as usize] as u32) << 24
    }

    fn crypt_block(&mut self, buf: &mut [u8; 16], encrypt: bool) {
        let word =
            |b: &[u8; 16], i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let input = *buf;
        let mut a = word(buf, 0) ^ self.key[0];
        let mut b = word(buf, 4) ^ self.key[1];
        let mut c = word(buf, 8) ^ self.key[2];
        let mut d = word(buf, 12) ^ self.key[3];
        for i in 0..RAR20_ROUNDS {
            let round = if encrypt { i } else { RAR20_ROUNDS - 1 - i };
            let key = self.key[(round & 3) as usize];
            let ta = a ^ self.subst(c.wrapping_add(d.rotate_left(11)) ^ key);
            let tb = b ^ self.subst((d ^ c.rotate_left(17)).wrapping_add(key));
            a = c;
            b = d;
            c = ta;
            d = tb;
        }
        buf[0..4].copy_from_slice(&(c ^ self.key[0]).to_le_bytes());
        buf[4..8].copy_from_slice(&(d ^ self.key[1]).to_le_bytes());
        buf[8..12].copy_from_slice(&(a ^ self.key[2]).to_le_bytes());
        buf[12..16].copy_from_slice(&(b ^ self.key[3]).to_le_bytes());
        // The key schedule advances over the ciphertext of every block.
        let cipher = if encrypt { *buf } else { input };
        for chunk in cipher.chunks_exact(4) {
            for (k, &v) in self.key.iter_mut().zip(chunk) {
                *k ^= crc_tab(v as u32);
            }
        }
    }

    fn decrypt(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_exact_mut(16) {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            self.crypt_block(&mut block, false);
            chunk.copy_from_slice(&block);
        }
    }
}

// ───────────────────────────── SHA-1 (RAR flavour) ─────────────────────────────

/// SHA-1 with the RAR 2.9/3.x key-derivation quirk: a 64-byte block hashed
/// straight out of the caller's buffer is overwritten with the last sixteen
/// words of its own message schedule. The password buffer is hashed 262144
/// times, so for long passwords the derived key depends on that side effect.
#[derive(Clone)]
struct Sha1 {
    h: [u32; 5],
    buf: [u8; 64],
    fill: usize,
    len: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            h: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            buf: [0; 64],
            fill: 0,
            len: 0,
        }
    }

    /// Hash one block; returns schedule words 64..80.
    fn compress(h: &mut [u32; 5], block: &[u8]) -> [u32; 16] {
        let mut w = [0u32; 80];
        for (slot, c) in w.iter_mut().zip(block.chunks_exact(4)) {
            *slot = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5A82_7999),
                1 => (b ^ c ^ d, 0x6ED9_EBA1),
                2 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        let mut tail = [0u32; 16];
        tail.copy_from_slice(&w[64..80]);
        tail
    }

    /// Absorb `data`. With `quirk`, whole blocks hashed directly from
    /// `data` are overwritten as the historic implementation did.
    fn update(&mut self, data: &mut [u8], quirk: bool) {
        self.len = self.len.wrapping_add(data.len() as u64);
        let mut i = 0usize;
        if self.fill + data.len() > 63 {
            i = 64 - self.fill;
            self.buf[self.fill..].copy_from_slice(&data[..i]);
            let block = self.buf;
            Self::compress(&mut self.h, &block);
            while i + 63 < data.len() {
                let tail = Self::compress(&mut self.h, &data[i..i + 64]);
                if quirk {
                    for (dst, word) in data[i..i + 64].chunks_exact_mut(4).zip(tail) {
                        dst.copy_from_slice(&word.to_le_bytes());
                    }
                }
                i += 64;
            }
            self.fill = 0;
        }
        let rest = data.len() - i;
        self.buf[self.fill..self.fill + rest].copy_from_slice(&data[i..]);
        self.fill += rest;
    }

    fn finish(mut self) -> [u32; 5] {
        let bits = self.len.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let padlen = if self.fill < 56 {
            56 - self.fill
        } else {
            120 - self.fill
        };
        self.update(&mut pad[..padlen], false);
        let mut lenb = bits.to_be_bytes();
        self.update(&mut lenb, false);
        self.h
    }
}

/// RAR 3.x key derivation: AES-128 key and IV from the password (as
/// UTF-16LE) and the optional 8-byte salt.
pub(super) fn rar3_kdf(password: &str, salt: Option<&[u8; 8]>) -> ([u8; 16], [u8; 16]) {
    const ROUNDS: u32 = 0x40000;
    let mut raw: Vec<u8> = password
        .encode_utf16()
        .take(127)
        .flat_map(|u| u.to_le_bytes())
        .collect();
    if let Some(s) = salt {
        raw.extend_from_slice(s);
    }
    let mut sha = Sha1::new();
    let mut iv = [0u8; 16];
    for i in 0..ROUNDS {
        sha.update(&mut raw, true);
        let mut num = [i as u8, (i >> 8) as u8, (i >> 16) as u8];
        sha.update(&mut num, false);
        if i % (ROUNDS / 16) == 0 {
            let digest = sha.clone().finish();
            iv[(i / (ROUNDS / 16)) as usize] = digest[4] as u8;
        }
    }
    let digest = sha.finish();
    let mut key = [0u8; 16];
    for (dst, word) in key.chunks_exact_mut(4).zip(digest) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    (key, iv)
}

// ───────────────────────────── RAR 5 ─────────────────────────────

/// Keys derived from a RAR 5 password.
#[derive(Clone)]
pub(super) struct Rar5Keys {
    pub key: [u8; 32],
    /// Keys the HMAC that tweaks stored checksums.
    pub hash_key: [u8; 32],
    /// Password check value.
    pub check: [u8; 8],
}

/// Largest KDF iteration exponent accepted (the reference tools' limit).
#[cfg(feature = "rar-aes")]
const RAR5_MAX_KDF_LG2: u8 = 24;

#[cfg(feature = "rar-aes")]
pub(super) fn rar5_kdf(password: &[u8], salt: &[u8; 16], lg2: u8) -> Result<Rar5Keys> {
    use purecrypto::hash::{Hmac, Sha256};
    if lg2 > RAR5_MAX_KDF_LG2 {
        return Err(Error::Unsupported(format!(
            "rar: KDF iteration count 2^{lg2} is over the 2^{RAR5_MAX_KDF_LG2} limit"
        )));
    }
    let base = Hmac::<Sha256>::new(password);
    let mut u: [u8; 32] = base.clone().chain(salt).chain(&[0, 0, 0, 1]).finalize();
    let mut f = u;
    let mut step = |rounds: u32, f: &mut [u8; 32]| {
        for _ in 0..rounds {
            u = base.clone().chain(&u).finalize();
            for (a, b) in f.iter_mut().zip(u) {
                *a ^= b;
            }
        }
    };
    step((1u32 << lg2) - 1, &mut f);
    let key = f;
    step(16, &mut f);
    let hash_key = f;
    step(16, &mut f);
    let mut check = [0u8; 8];
    for (i, v) in f.iter().enumerate() {
        check[i % 8] ^= v;
    }
    Ok(Rar5Keys {
        key,
        hash_key,
        check,
    })
}

#[cfg(not(feature = "rar-aes"))]
pub(super) fn rar5_kdf(_password: &[u8], _salt: &[u8; 16], _lg2: u8) -> Result<Rar5Keys> {
    Err(needs_aes())
}

#[cfg(not(feature = "rar-aes"))]
fn needs_aes() -> Error {
    Error::Unsupported("rar: AES-encrypted archives need the `rar-aes` feature".into())
}

/// The RAR 5 keyed transform of a stored CRC-32.
#[cfg(feature = "rar-aes")]
pub(super) fn rar5_tweak_crc(hash_key: &[u8; 32], crc: u32) -> u32 {
    use purecrypto::hash::{Hmac, Sha256};
    let digest: [u8; 32] = Hmac::<Sha256>::mac(hash_key, &crc.to_le_bytes());
    let mut out = 0u32;
    for (i, v) in digest.iter().enumerate() {
        out ^= (*v as u32) << ((i & 3) * 8);
    }
    out
}

/// The RAR 5 keyed transform of a stored BLAKE2sp digest.
#[cfg(feature = "rar-aes")]
pub(super) fn rar5_tweak_blake(hash_key: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    use purecrypto::hash::{Hmac, Sha256};
    Hmac::<Sha256>::mac(hash_key, digest)
}

#[cfg(not(feature = "rar-aes"))]
pub(super) fn rar5_tweak_crc(_hash_key: &[u8; 32], crc: u32) -> u32 {
    crc
}

#[cfg(not(feature = "rar-aes"))]
pub(super) fn rar5_tweak_blake(_hash_key: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    *digest
}

/// Whether the 12-byte password check field (8 check bytes and the first
/// four bytes of their SHA-256) is intact.
#[cfg(feature = "rar-aes")]
pub(super) fn rar5_check_field_valid(field: &[u8; 12]) -> bool {
    use purecrypto::hash::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(&field[..8]);
    let d: [u8; 32] = h.finalize();
    d[..4] == field[8..]
}

#[cfg(not(feature = "rar-aes"))]
pub(super) fn rar5_check_field_valid(_field: &[u8; 12]) -> bool {
    false
}

// ───────────────────────────── stream cipher ─────────────────────────────

/// A decryptor for one packed stream.
pub(super) enum Cipher {
    Rar13(Rar13),
    Rar15(Rar15),
    Rar20(Box<Rar20>),
    #[cfg(feature = "rar-aes")]
    Aes128(Box<purecrypto::cipher::Cbc<purecrypto::cipher::Aes128>>),
    #[cfg(feature = "rar-aes")]
    Aes256(Box<purecrypto::cipher::Cbc<purecrypto::cipher::Aes256>>),
}

impl Cipher {
    pub(super) fn rar13(password: &[u8]) -> Self {
        Self::Rar13(Rar13::new(password))
    }

    pub(super) fn rar15(password: &[u8]) -> Self {
        Self::Rar15(Rar15::new(password))
    }

    pub(super) fn rar20(password: &[u8]) -> Self {
        Self::Rar20(Box::new(Rar20::new(password)))
    }

    #[cfg(feature = "rar-aes")]
    pub(super) fn aes128(key: &[u8; 16], iv: &[u8; 16]) -> Result<Self> {
        use purecrypto::cipher::{Aes128, Cbc};
        Ok(Self::Aes128(Box::new(Cbc::new(Aes128::new(key), iv))))
    }

    #[cfg(not(feature = "rar-aes"))]
    pub(super) fn aes128(_key: &[u8; 16], _iv: &[u8; 16]) -> Result<Self> {
        Err(needs_aes())
    }

    #[cfg(feature = "rar-aes")]
    pub(super) fn aes256(key: &[u8; 32], iv: &[u8; 16]) -> Result<Self> {
        use purecrypto::cipher::{Aes256, Cbc};
        Ok(Self::Aes256(Box::new(Cbc::new(Aes256::new(key), iv))))
    }

    #[cfg(not(feature = "rar-aes"))]
    pub(super) fn aes256(_key: &[u8; 32], _iv: &[u8; 16]) -> Result<Self> {
        Err(needs_aes())
    }

    /// Cipher block size: data is decrypted in multiples of this.
    pub(super) fn block(&self) -> usize {
        match self {
            Self::Rar13(_) | Self::Rar15(_) => 1,
            _ => 16,
        }
    }

    /// Decrypt `data` in place; its length is a multiple of [`block`].
    ///
    /// [`block`]: Self::block
    pub(super) fn decrypt(&mut self, data: &mut [u8]) -> Result<()> {
        match self {
            Self::Rar13(c) => c.decrypt(data),
            Self::Rar15(c) => c.decrypt(data),
            Self::Rar20(c) => c.decrypt(data),
            #[cfg(feature = "rar-aes")]
            Self::Aes128(c) => c.decrypt(data).map_err(|_| {
                Error::InvalidImage("rar: encrypted data is not block-aligned".into())
            })?,
            #[cfg(feature = "rar-aes")]
            Self::Aes256(c) => c.decrypt(data).map_err(|_| {
                Error::InvalidImage("rar: encrypted data is not block-aligned".into())
            })?,
        }
        Ok(())
    }
}

// ───────────────────────────── BLAKE2sp ─────────────────────────────

const B2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const B2S_SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// One BLAKE2s node of the BLAKE2sp tree.
#[derive(Clone)]
struct Blake2sNode {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    fill: usize,
    last_node: bool,
}

impl Blake2sNode {
    /// Fan-out 8, depth 2, 32-byte digests, unkeyed.
    fn new(node_offset: u8, node_depth: u8, last_node: bool) -> Self {
        let mut h = B2S_IV;
        h[0] ^= 32 | (8 << 16) | (2 << 24);
        h[2] ^= node_offset as u32;
        h[3] ^= ((node_depth as u32) << 16) | (32 << 24);
        Self {
            h,
            t: 0,
            buf: [0; 64],
            fill: 0,
            last_node,
        }
    }

    fn compress(&mut self, last: bool) {
        let mut m = [0u32; 16];
        for (slot, c) in m.iter_mut().zip(self.buf.chunks_exact(4)) {
            *slot = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&B2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
            if self.last_node {
                v[15] = !v[15];
            }
        }
        #[inline(always)]
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        for s in &B2S_SIGMA {
            let x = |i: usize| m[s[i] as usize];
            g(&mut v, 0, 4, 8, 12, x(0), x(1));
            g(&mut v, 1, 5, 9, 13, x(2), x(3));
            g(&mut v, 2, 6, 10, 14, x(4), x(5));
            g(&mut v, 3, 7, 11, 15, x(6), x(7));
            g(&mut v, 0, 5, 10, 15, x(8), x(9));
            g(&mut v, 1, 6, 11, 12, x(10), x(11));
            g(&mut v, 2, 7, 8, 13, x(12), x(13));
            g(&mut v, 3, 4, 9, 14, x(14), x(15));
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.fill == 64 {
                self.t = self.t.wrapping_add(64);
                self.compress(false);
                self.fill = 0;
            }
            let n = data.len().min(64 - self.fill);
            self.buf[self.fill..self.fill + n].copy_from_slice(&data[..n]);
            self.fill += n;
            data = &data[n..];
        }
    }

    fn finish(mut self) -> [u8; 32] {
        self.t = self.t.wrapping_add(self.fill as u64);
        self.buf[self.fill..].fill(0);
        self.compress(true);
        let mut out = [0u8; 32];
        for (dst, word) in out.chunks_exact_mut(4).zip(self.h) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// BLAKE2sp with a 32-byte digest: eight BLAKE2s leaves fed 64-byte blocks
/// round-robin, hashed together by a root node.
#[derive(Clone)]
pub(super) struct Blake2sp {
    leaves: [Blake2sNode; 8],
    /// Bytes absorbed so far, modulo the 512-byte round.
    phase: usize,
}

impl Blake2sp {
    pub(super) fn new() -> Self {
        Self {
            leaves: std::array::from_fn(|i| Blake2sNode::new(i as u8, 0, i == 7)),
            phase: 0,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let leaf = self.phase / 64;
            let n = data.len().min(64 - self.phase % 64);
            self.leaves[leaf].update(&data[..n]);
            self.phase = (self.phase + n) % 512;
            data = &data[n..];
        }
    }

    pub(super) fn finish(self) -> [u8; 32] {
        let mut root = Blake2sNode::new(0, 1, true);
        for leaf in self.leaves {
            root.update(&leaf.finish());
        }
        root.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|v| format!("{v:02x}")).collect()
    }

    #[test]
    fn sha1_matches_reference_vectors() {
        let digest = |data: &[u8]| {
            let mut s = Sha1::new();
            let mut d = data.to_vec();
            s.update(&mut d, false);
            let h = s.finish();
            h.iter().map(|w| format!("{w:08x}")).collect::<String>()
        };
        assert_eq!(digest(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(digest(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            digest(&[b'a'; 200]),
            // sha1 of 200 'a' bytes, spanning direct and buffered blocks.
            "e61cfffe0d9195a525fc6cf06ca2d77119c24a40"
        );
    }

    #[test]
    fn blake2sp_matches_reference_vectors() {
        assert_eq!(
            hex(&Blake2sp::new().finish()),
            "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"
        );
        // Keyless BLAKE2sp of bytes 00..=ff fed in uneven pieces must equal
        // the one-shot digest.
        let data: Vec<u8> = (0..=255u8).cycle().take(3000).collect();
        let mut a = Blake2sp::new();
        a.update(&data);
        let mut b = Blake2sp::new();
        for piece in data.chunks(77) {
            b.update(piece);
        }
        assert_eq!(a.finish(), b.finish());
    }
}
