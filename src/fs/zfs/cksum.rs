//! Block checksums: fletcher2/4, SHA-256, SHA-512/256, Skein-512-256,
//! Edon-R-512 and BLAKE3. Skein and Edon-R are implemented here from their
//! SHA-3 submissions; the rest come from `purecrypto`.

use super::En;
use crate::{Error, Result};
use purecrypto::hash::{Blake3, Digest, Sha256, Sha512_256};

pub(crate) const LABEL: u8 = 3;
pub(crate) const GANG_HEADER: u8 = 4;
const OFF: u8 = 2;
const FLETCHER2: u8 = 6;
const FLETCHER4: u8 = 7;
const SHA256: u8 = 8;
const NOPARITY: u8 = 10;
const SHA512: u8 = 11;
const SKEIN: u8 = 12;
const EDONR: u8 = 13;
const BLAKE3: u8 = 14;

pub(crate) fn name(kind: u8) -> &'static str {
    match kind {
        OFF => "off",
        LABEL => "label",
        GANG_HEADER => "gang_header",
        5 => "zilog",
        FLETCHER2 => "fletcher2",
        FLETCHER4 => "fletcher4",
        SHA256 => "sha256",
        9 => "zilog2",
        NOPARITY => "noparity",
        SHA512 => "sha512",
        SKEIN => "skein",
        EDONR => "edonr",
        BLAKE3 => "blake3",
        _ => "unknown",
    }
}

/// Whether `kind` needs the pool's checksum salt.
pub(crate) fn salted(kind: u8) -> bool {
    matches!(kind, SKEIN | EDONR | BLAKE3)
}

/// Whether `kind` is not dedup-grade: such a checksum has its halves XORed
/// together when an encrypted pointer keeps only two of its words.
pub(crate) fn weak(kind: u8) -> bool {
    matches!(kind, FLETCHER2 | FLETCHER4 | EDONR)
}

/// Whether `kind` is one this reader can compute (or deliberately skips).
pub(crate) fn check_kind(kind: u8) -> Result<()> {
    match kind {
        OFF | LABEL | GANG_HEADER | FLETCHER2 | FLETCHER4 | SHA256 | NOPARITY | SHA512 | SKEIN
        | EDONR | BLAKE3 => Ok(()),
        other => Err(Error::Unsupported(format!(
            "zfs: checksum algorithm {other} ({})",
            name(other)
        ))),
    }
}

fn fletcher2(data: &[u8], en: En) -> [u64; 4] {
    let (mut a0, mut a1, mut b0, mut b1) = (0u64, 0u64, 0u64, 0u64);
    for pair in data.chunks_exact(16) {
        a0 = a0.wrapping_add(en.w64(&pair[..8]));
        a1 = a1.wrapping_add(en.w64(&pair[8..]));
        b0 = b0.wrapping_add(a0);
        b1 = b1.wrapping_add(a1);
    }
    [a0, a1, b0, b1]
}

fn fletcher4(data: &[u8], en: En) -> [u64; 4] {
    let (mut a, mut b, mut c, mut d) = (0u64, 0u64, 0u64, 0u64);
    for w in data.chunks_exact(4) {
        let v = match en {
            En::Le => u32::from_le_bytes([w[0], w[1], w[2], w[3]]),
            En::Be => u32::from_be_bytes([w[0], w[1], w[2], w[3]]),
        };
        a = a.wrapping_add(u64::from(v));
        b = b.wrapping_add(a);
        c = c.wrapping_add(b);
        d = d.wrapping_add(c);
    }
    [a, b, c, d]
}

fn words(bytes: &[u8], en: En) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (o, c) in out.iter_mut().zip(bytes.chunks_exact(8)) {
        *o = en.w64(c);
    }
    out
}

/// Compute the checksum of `data` as the four words a block pointer holds.
/// `en` is the byte order of the checksummed block; `salt` is the pool's
/// checksum salt (needed by Skein, Edon-R and BLAKE3 only). `None` means the
/// algorithm does not check anything.
pub(crate) fn compute(
    kind: u8,
    data: &[u8],
    en: En,
    salt: Option<&[u8; 32]>,
) -> Result<Option<[u64; 4]>> {
    let need_salt = || {
        salt.ok_or_else(|| {
            Error::InvalidImage(format!(
                "zfs: {} checksum used before the pool's checksum salt is known",
                name(kind)
            ))
        })
    };
    Ok(Some(match kind {
        OFF | NOPARITY => return Ok(None),
        FLETCHER2 => fletcher2(data, en),
        FLETCHER4 => fletcher4(data, en),
        // SHA-256 is stored as big-endian words whatever the pool.
        SHA256 | LABEL | GANG_HEADER => words(&Sha256::digest(data), En::Be),
        // These are copied byte-for-byte into the pointer by the
        // writer, i.e. in the block's own byte order.
        SHA512 => words(&Sha512_256::digest(data), en),
        SKEIN => words(&skein_512_256(need_salt()?, data), en),
        EDONR => words(&edonr_keyed(need_salt()?, data)[..32], en),
        BLAKE3 => {
            let mut h = Blake3::new_keyed(need_salt()?);
            h.update(data);
            words(&h.finalize(), en)
        }
        other => {
            check_kind(other)?;
            return Ok(None);
        }
    }))
}

// ───────────────────────────── Skein-512 ─────────────────────────────

const SKEIN_ROT: [[u32; 4]; 8] = [
    [46, 36, 19, 37],
    [33, 27, 14, 42],
    [17, 49, 36, 39],
    [44, 9, 54, 56],
    [39, 30, 34, 24],
    [13, 50, 10, 17],
    [25, 29, 39, 43],
    [8, 35, 56, 22],
];
const SKEIN_PERM: [usize; 8] = [2, 1, 4, 7, 6, 5, 0, 3];
const SKEIN_PARITY: u64 = 0x1BD1_1BDA_A9FC_1A22;

const T_KEY: u64 = 0;
const T_CFG: u64 = 4;
const T_MSG: u64 = 48;
const T_OUT: u64 = 63;

/// Threefish-512 encryption of `block` under `key` and `tweak`.
fn threefish512(key: &[u64; 8], tweak: [u64; 2], block: &[u64; 8]) -> [u64; 8] {
    let mut k = [0u64; 9];
    k[..8].copy_from_slice(key);
    k[8] = key.iter().fold(SKEIN_PARITY, |a, b| a ^ b);
    let t = [tweak[0], tweak[1], tweak[0] ^ tweak[1]];
    let mut v = *block;
    for round in 0..72usize {
        if round % 4 == 0 {
            let s = round / 4;
            for (i, x) in v.iter_mut().enumerate() {
                *x = x.wrapping_add(k[(s + i) % 9]);
            }
            v[5] = v[5].wrapping_add(t[s % 3]);
            v[6] = v[6].wrapping_add(t[(s + 1) % 3]);
            v[7] = v[7].wrapping_add(s as u64);
        }
        for (j, rot) in SKEIN_ROT[round % 8].iter().enumerate() {
            let (a, b) = (2 * j, 2 * j + 1);
            v[a] = v[a].wrapping_add(v[b]);
            v[b] = v[b].rotate_left(*rot) ^ v[a];
        }
        let old = v;
        for (i, x) in v.iter_mut().enumerate() {
            *x = old[SKEIN_PERM[i]];
        }
    }
    for (i, x) in v.iter_mut().enumerate() {
        *x = x.wrapping_add(k[(18 + i) % 9]);
    }
    v[5] = v[5].wrapping_add(t[18 % 3]);
    v[6] = v[6].wrapping_add(t[19 % 3]);
    v[7] = v[7].wrapping_add(18);
    v
}

/// One UBI pass over `msg` with block type `ty`, chaining from `g`.
fn skein_ubi(g: &mut [u64; 8], ty: u64, msg: &[u8]) {
    let mut pos = 0usize;
    let mut first = true;
    loop {
        let rest = &msg[pos..];
        let take = rest.len().min(64);
        let last = rest.len() <= 64;
        let mut bytes = [0u8; 64];
        bytes[..take].copy_from_slice(&rest[..take]);
        let mut m = [0u64; 8];
        for (w, c) in m.iter_mut().zip(bytes.chunks_exact(8)) {
            *w = En::Le.w64(c);
        }
        pos += take;
        let mut t1 = ty << 56;
        if first {
            t1 |= 1 << 62;
        }
        if last {
            t1 |= 1 << 63;
        }
        let e = threefish512(g, [pos as u64, t1], &m);
        for i in 0..8 {
            g[i] = e[i] ^ m[i];
        }
        first = false;
        if last {
            return;
        }
    }
}

fn skein_512(out_bits: u64, key: Option<&[u8]>, data: &[u8]) -> [u8; 64] {
    let mut g = [0u64; 8];
    if let Some(key) = key {
        skein_ubi(&mut g, T_KEY, key);
    }
    let mut cfg = [0u8; 32];
    cfg[..4].copy_from_slice(b"SHA3");
    cfg[4] = 1;
    cfg[8..16].copy_from_slice(&out_bits.to_le_bytes());
    skein_ubi(&mut g, T_CFG, &cfg);
    skein_ubi(&mut g, T_MSG, data);
    skein_ubi(&mut g, T_OUT, &[0u8; 8]);
    let mut out = [0u8; 64];
    for (c, w) in out.chunks_exact_mut(8).zip(g) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Skein-512-256 MAC keyed with the pool salt, as ZFS's `skein` checksum.
fn skein_512_256(salt: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let full = skein_512(256, Some(salt), data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

// ───────────────────────────── Edon-R-512 ─────────────────────────────

const EDONR_INIT: [u64; 16] = [
    0x8081828384858687,
    0x88898a8b8c8d8e8f,
    0x9091929394959697,
    0x98999a9b9c9d9e9f,
    0xa0a1a2a3a4a5a6a7,
    0xa8a9aaabacadaeaf,
    0xb0b1b2b3b4b5b6b7,
    0xb8b9babbbcbdbebf,
    0xc0c1c2c3c4c5c6c7,
    0xc8c9cacbcccdcecf,
    0xd0d1d2d3d4d5d6d7,
    0xd8d9dadbdcdddedf,
    0xe0e1e2e3e4e5e6e7,
    0xe8e9eaebecedeeef,
    0xf0f1f2f3f4f5f6f7,
    0xf8f9fafbfcfdfeff,
];

/// The Edon-R quasigroup operation on two 8-word operands.
fn edonr_q(x: &[u64; 8], y: &[u64; 8]) -> [u64; 8] {
    let add = |a: u64, b: u64| a.wrapping_add(b);
    // First Latin square on `x`.
    let z1 = add(x[0], x[4]);
    let z2 = add(x[1], x[7]);
    let z5 = add(z1, z2);
    let z3 = add(x[2], x[3]);
    let z4 = add(x[5], x[6]);
    let z6 = add(z3, z4);
    let s = [
        add(add(0xaaaa_aaaa_aaaa_aaaa, z5), x[2]),
        add(z5, x[3]).rotate_left(5),
        add(z5, x[6]).rotate_left(15),
        add(z6, x[7]).rotate_left(22),
        add(z6, x[1]).rotate_left(31),
        add(add(z1, z3), x[5]).rotate_left(40),
        add(add(z2, z4), x[0]).rotate_left(50),
        add(z6, x[4]).rotate_left(59),
    ];
    // Second Latin square on `y`.
    let z1 = add(y[0], y[1]);
    let z2 = add(y[2], y[5]);
    let z6 = add(z1, z2);
    let z3 = add(y[3], y[4]);
    let z5 = add(z1, z3);
    let z4 = add(y[6], y[7]);
    let z8 = add(z3, z4);
    let z7 = add(z2, z4);
    let t = [
        add(add(!0xaaaa_aaaa_aaaa_aaaa, z6), y[7]),
        add(z5, y[6]).rotate_left(10),
        add(z6, y[3]).rotate_left(19),
        add(z8, y[2]).rotate_left(29),
        add(z5, y[5]).rotate_left(36),
        add(z7, y[4]).rotate_left(44),
        add(z7, y[1]).rotate_left(48),
        add(z8, y[0]).rotate_left(55),
    ];
    // Combine.
    let z1 = s[0] ^ s[4];
    let z5 = t[0] ^ t[1];
    let z8 = t[6] ^ t[7];
    let z3 = s[2] ^ s[3];
    let z7 = t[3] ^ t[4];
    let z4 = s[5] ^ s[6];
    let z6 = t[2] ^ t[5];
    let z2 = s[1] ^ s[7];
    [
        add(z1 ^ s[1], z5 ^ t[5]),
        add(z1 ^ s[7], t[2] ^ z8),
        add(z2 ^ s[6], z5 ^ t[3]),
        add(z3 ^ s[4], t[0] ^ z7),
        add(s[0] ^ z2, t[1] ^ z6),
        add(s[3] ^ z4, z7 ^ t[6]),
        add(s[2] ^ z4, z6 ^ t[7]),
        add(z3 ^ s[5], t[4] ^ z8),
    ]
}

fn rev8(v: &[u64]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for (o, s) in out.iter_mut().zip(v.iter().rev()) {
        *o = *s;
    }
    out
}

fn edonr_block(p: &mut [u64; 16], block: &[u8]) {
    let mut d = [0u64; 16];
    for (w, c) in d.iter_mut().zip(block.chunks_exact(8)) {
        *w = En::Le.w64(c);
    }
    let lo = |v: &[u64; 16]| -> [u64; 8] {
        let mut o = [0u64; 8];
        o.copy_from_slice(&v[..8]);
        o
    };
    let hi = |v: &[u64; 16]| -> [u64; 8] {
        let mut o = [0u64; 8];
        o.copy_from_slice(&v[8..]);
        o
    };
    let (d_lo, d_hi) = (lo(&d), hi(&d));
    // First row.
    let mut pp = edonr_q(&rev8(&d[8..]), &d_lo);
    let mut qq = edonr_q(&pp, &d_hi);
    // Second row.
    pp = edonr_q(&hi(p), &pp);
    qq = edonr_q(&pp, &qq);
    // Third row.
    pp = edonr_q(&pp, &lo(p));
    qq = edonr_q(&qq, &pp);
    // Fourth row.
    pp = edonr_q(&rev8(&d[..8]), &pp);
    qq = edonr_q(&pp, &qq);
    for i in 0..8 {
        p[i] ^= d[8 + i] ^ pp[i];
        p[8 + i] ^= d[i] ^ qq[i];
    }
}

/// Edon-R-512 over the concatenation of `parts`.
fn edonr_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut p = EDONR_INIT;
    let mut buf = [0u8; 256];
    let mut fill = 0usize;
    let mut total: u64 = 0;
    for part in parts {
        total = total.wrapping_add(part.len() as u64);
        let mut rest = *part;
        if fill > 0 {
            let take = rest.len().min(128 - fill);
            buf[fill..fill + take].copy_from_slice(&rest[..take]);
            fill += take;
            rest = &rest[take..];
            if fill == 128 {
                edonr_block(&mut p, &buf[..128]);
                fill = 0;
            }
        }
        let mut blocks = rest.chunks_exact(128);
        for b in &mut blocks {
            edonr_block(&mut p, b);
        }
        let tail = blocks.remainder();
        buf[fill..fill + tail.len()].copy_from_slice(tail);
        fill += tail.len();
    }
    // Padding: a single 1 bit, zeros, then the bit count.
    buf[fill] = 0x80;
    for b in &mut buf[fill + 1..] {
        *b = 0;
    }
    let bits = total.wrapping_mul(8).to_le_bytes();
    if fill * 8 < 960 {
        buf[120..128].copy_from_slice(&bits);
        edonr_block(&mut p, &buf[..128]);
    } else {
        buf[248..256].copy_from_slice(&bits);
        edonr_block(&mut p, &buf[..128]);
        edonr_block(&mut p, &buf[128..]);
    }
    let mut out = [0u8; 64];
    for (c, w) in out.chunks_exact_mut(8).zip(&p[8..]) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// ZFS's keyed Edon-R: the salt is stretched to one block,
/// `H(salt) ‖ H(H(salt))`, and prefixed to the data.
fn edonr_keyed(salt: &[u8; 32], data: &[u8]) -> [u8; 64] {
    let h1 = edonr_512(&[salt]);
    let h2 = edonr_512(&[&h1]);
    let mut key = [0u8; 128];
    key[..64].copy_from_slice(&h1);
    key[64..].copy_from_slice(&h2);
    edonr_512(&[&key, data])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn skein_512_256_empty() {
        // Skein 1.3 reference value for the empty message.
        assert_eq!(
            hex(&skein_512(256, None, b"")[..32]),
            "39ccc4554a8b31853b9de7a1fe638a24cce6b35a55f2431009e18780335d2621"
        );
    }

    #[test]
    fn skein_512_512_vectors() {
        // Skein 1.3 specification, appendix C: 1-byte message 0xFF.
        assert_eq!(
            hex(&skein_512(512, None, &[0xff])),
            "71b7bce6fe6452227b9ced6014249e5bf9a9754c3ad618ccc4e0aae16b316cc8\
             ca698d864307ed3e80b6ef1570812ac5272dc409b5a012df2a579102f340617a"
        );
    }

    #[test]
    fn fletcher() {
        let data: Vec<u8> = (0..64u8).collect();
        let le = fletcher4(&data, En::Le);
        let be = fletcher4(&data, En::Be);
        assert_ne!(le, be);
        assert_eq!(
            le[0],
            (0..16u64)
                .map(|i| 0x0302_0100 + i * 0x0404_0404)
                .sum::<u64>()
        );
        assert_eq!(fletcher2(&data, En::Le)[0], {
            (0..4u64).fold(0u64, |a, i| {
                a.wrapping_add(0x0706_0504_0302_0100 + i * 0x1010_1010_1010_1010)
            })
        });
    }
}
