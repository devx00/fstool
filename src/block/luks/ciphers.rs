//! Block ciphers dm-crypt offers that `purecrypto` does not ship: Serpent,
//! Twofish and CAST-256 (the kernel's `cast6`).
//!
//! Each is written from its public specification — the Serpent AES
//! submission, the Twofish paper, RFC 2612 — and checked against the
//! vectors those publish plus known answers taken from the Linux crypto
//! API (see the tests). All three have a 128-bit block and implement
//! `purecrypto`'s [`BlockCipher`], so the generic XTS/CBC/CTR wrappers
//! take them unchanged.
//!
//! None of this is constant-time: Twofish and CAST-256 index tables with
//! key-dependent bytes. That is acceptable for reading an image at rest
//! and would not be for a network service.

use purecrypto::cipher::BlockCipher;

use super::cast_sbox::{S1, S2, S3, S4};

fn words_le(b: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

fn put_words_le(b: &mut [u8; 16], w: [u32; 4]) {
    for (c, w) in b.chunks_exact_mut(4).zip(w) {
        c.copy_from_slice(&w.to_le_bytes());
    }
}

fn words_be(b: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

fn put_words_be(b: &mut [u8; 16], w: [u32; 4]) {
    for (c, w) in b.chunks_exact_mut(4).zip(w) {
        c.copy_from_slice(&w.to_be_bytes());
    }
}

// ------------------------------------------------------------------ Serpent

/// The eight Serpent S-boxes.
const SERPENT_SBOX: [[u8; 16]; 8] = [
    [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
    [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
    [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
    [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
    [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
    [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
    [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
];

const fn invert_sbox(s: &[u8; 16]) -> [u8; 16] {
    let mut inv = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        inv[s[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

/// Algebraic normal form of one S-box: for output bit `k`, bit `m` of
/// `anf[k]` says whether the product of the input bits selected by `m`
/// contributes. Serpent applies its S-boxes bit-sliced — 32 copies at
/// once across four words — and the ANF lets that be done with word-wide
/// ANDs and XORs instead of 32 table lookups.
const fn anf(s: &[u8; 16]) -> [u16; 4] {
    let mut out = [0u16; 4];
    let mut k = 0;
    while k < 4 {
        let mut t = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            t[i] = (s[i] >> k) & 1;
            i += 1;
        }
        // Möbius transform: truth table → ANF coefficients.
        let mut step = 1;
        while step < 16 {
            let mut i = 0;
            while i < 16 {
                if i & step != 0 {
                    t[i] ^= t[i ^ step];
                }
                i += 1;
            }
            step <<= 1;
        }
        let mut i = 0;
        while i < 16 {
            out[k] |= (t[i] as u16) << i;
            i += 1;
        }
        k += 1;
    }
    out
}

const fn anf_all(inverse: bool) -> [[u16; 4]; 8] {
    let mut out = [[0u16; 4]; 8];
    let mut i = 0;
    while i < 8 {
        out[i] = if inverse {
            anf(&invert_sbox(&SERPENT_SBOX[i]))
        } else {
            anf(&SERPENT_SBOX[i])
        };
        i += 1;
    }
    out
}

const SERPENT_ANF: [[u16; 4]; 8] = anf_all(false);
const SERPENT_INV_ANF: [[u16; 4]; 8] = anf_all(true);

/// Apply one S-box to the 32 nibbles sliced across `x` (bit `j` of
/// `x[0]` is the low bit of nibble `j`).
fn serpent_sbox(anf: &[u16; 4], x: [u32; 4]) -> [u32; 4] {
    let mut m = [0u32; 16];
    m[0] = !0;
    m[1] = x[0];
    m[2] = x[1];
    m[4] = x[2];
    m[8] = x[3];
    m[3] = m[1] & m[2];
    m[5] = m[1] & m[4];
    m[6] = m[2] & m[4];
    m[7] = m[3] & m[4];
    m[9] = m[1] & m[8];
    m[10] = m[2] & m[8];
    m[11] = m[3] & m[8];
    m[12] = m[4] & m[8];
    m[13] = m[5] & m[8];
    m[14] = m[6] & m[8];
    m[15] = m[7] & m[8];
    let mut out = [0u32; 4];
    for (o, &coef) in out.iter_mut().zip(anf) {
        let mut acc = 0u32;
        for (i, &mono) in m.iter().enumerate() {
            acc ^= mono & 0u32.wrapping_sub(((coef >> i) & 1) as u32);
        }
        *o = acc;
    }
    out
}

/// Serpent with a key of `N` bytes (16, 24 or 32 as dm-crypt uses it;
/// any `N ≤ 32` is defined by the specification's padding rule).
#[derive(Clone)]
pub struct Serpent<const N: usize> {
    rk: [[u32; 4]; 33],
}

impl<const N: usize> Serpent<N> {
    pub fn new(key: &[u8; N]) -> Self {
        // Short keys are padded with a single 1 bit and zeros to 256 bits.
        let mut padded = [0u8; 32];
        let n = N.min(32);
        padded[..n].copy_from_slice(&key[..n]);
        if n < 32 {
            padded[n] = 1;
        }
        let mut w = [0u32; 140];
        for (i, c) in padded.chunks_exact(4).enumerate() {
            w[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 8..140 {
            w[i] = (w[i - 8] ^ w[i - 5] ^ w[i - 3] ^ w[i - 1] ^ 0x9e37_79b9 ^ (i as u32 - 8))
                .rotate_left(11);
        }
        let mut rk = [[0u32; 4]; 33];
        for (i, k) in rk.iter_mut().enumerate() {
            let x = [w[8 + 4 * i], w[9 + 4 * i], w[10 + 4 * i], w[11 + 4 * i]];
            // Round key i goes through S-box (3 − i) mod 8.
            *k = serpent_sbox(&SERPENT_ANF[(3 + 8 * 5 - i) % 8], x);
        }
        Self { rk }
    }
}

impl<const N: usize> BlockCipher for Serpent<N> {
    const BLOCK_SIZE: usize = 16;
    const KEY_SIZE: usize = N;

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut x = words_le(block);
        for r in 0..32 {
            for (x, k) in x.iter_mut().zip(self.rk[r]) {
                *x ^= k;
            }
            x = serpent_sbox(&SERPENT_ANF[r % 8], x);
            if r < 31 {
                let [mut a, mut b, mut c, mut d] = x;
                a = a.rotate_left(13);
                c = c.rotate_left(3);
                b ^= a ^ c;
                d ^= c ^ (a << 3);
                b = b.rotate_left(1);
                d = d.rotate_left(7);
                a ^= b ^ d;
                c ^= d ^ (b << 7);
                a = a.rotate_left(5);
                c = c.rotate_left(22);
                x = [a, b, c, d];
            } else {
                for (x, k) in x.iter_mut().zip(self.rk[32]) {
                    *x ^= k;
                }
            }
        }
        put_words_le(block, x);
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut x = words_le(block);
        for r in (0..32).rev() {
            if r < 31 {
                let [mut a, mut b, mut c, mut d] = x;
                c = c.rotate_right(22);
                a = a.rotate_right(5);
                c ^= d ^ (b << 7);
                a ^= b ^ d;
                d = d.rotate_right(7);
                b = b.rotate_right(1);
                d ^= c ^ (a << 3);
                b ^= a ^ c;
                c = c.rotate_right(3);
                a = a.rotate_right(13);
                x = [a, b, c, d];
            } else {
                for (x, k) in x.iter_mut().zip(self.rk[32]) {
                    *x ^= k;
                }
            }
            x = serpent_sbox(&SERPENT_INV_ANF[r % 8], x);
            for (x, k) in x.iter_mut().zip(self.rk[r]) {
                *x ^= k;
            }
        }
        put_words_le(block, x);
    }
}

// ------------------------------------------------------------------ Twofish

/// The 4-bit tables the two fixed byte permutations `q0`/`q1` are built
/// from.
const TWOFISH_Q_T: [[[u8; 16]; 4]; 2] = [
    [
        [8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4],
        [14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13],
        [11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1],
        [13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10],
    ],
    [
        [2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5],
        [1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8],
        [4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15],
        [11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10],
    ],
];

const fn ror4(x: u8, n: u32) -> u8 {
    ((x >> n) | (x << (4 - n))) & 15
}

const fn twofish_q(t: &[[u8; 16]; 4]) -> [u8; 256] {
    let mut q = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        let a0 = (x >> 4) as u8;
        let b0 = (x & 15) as u8;
        let a1 = a0 ^ b0;
        let b1 = a0 ^ ror4(b0, 1) ^ ((a0 << 3) & 15);
        let a2 = t[0][a1 as usize];
        let b2 = t[1][b1 as usize];
        let a3 = a2 ^ b2;
        let b3 = a2 ^ ror4(b2, 1) ^ ((a2 << 3) & 15);
        let a4 = t[2][a3 as usize];
        let b4 = t[3][b3 as usize];
        q[x] = (b4 << 4) | a4;
        x += 1;
    }
    q
}

const Q0: [u8; 256] = twofish_q(&TWOFISH_Q_T[0]);
const Q1: [u8; 256] = twofish_q(&TWOFISH_Q_T[1]);

/// Multiply in GF(2⁸) modulo `poly` (given with its x⁸ term).
const fn gf_mul(mut a: u8, mut b: u8, poly: u16) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= (poly & 0xff) as u8;
        }
        b >>= 1;
    }
    r
}

const MDS_POLY: u16 = 0x169;
const RS_POLY: u16 = 0x14d;

const MDS: [[u8; 4]; 4] = [
    [0x01, 0xef, 0x5b, 0x5b],
    [0x5b, 0xef, 0xef, 0x01],
    [0xef, 0x5b, 0x01, 0xef],
    [0xef, 0x01, 0xef, 0x5b],
];

const RS: [[u8; 8]; 4] = [
    [0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e],
    [0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5],
    [0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19],
    [0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03],
];

/// `MDS_COL[j][y]`: the MDS matrix's column `j` times byte `y`, packed as
/// the little-endian output word.
const fn mds_columns() -> [[u32; 256]; 4] {
    let mut t = [[0u32; 256]; 4];
    let mut j = 0;
    while j < 4 {
        let mut y = 0;
        while y < 256 {
            let mut w = 0u32;
            let mut i = 0;
            while i < 4 {
                w |= (gf_mul(MDS[i][j], y as u8, MDS_POLY) as u32) << (8 * i);
                i += 1;
            }
            t[j][y] = w;
            y += 1;
        }
        j += 1;
    }
    t
}

static MDS_COL: [[u32; 256]; 4] = mds_columns();

/// The byte-substitution half of Twofish's `h`: `x` through the key-
/// dependent chain of `q` permutations, before the MDS multiply.
/// `l[i]` is the specification's `L_i`; `k = l.len()` is 2, 3 or 4.
fn twofish_h_bytes(x: [u8; 4], l: &[[u8; 4]]) -> [u8; 4] {
    let mut y = x;
    if l.len() >= 4 {
        y = [
            Q1[y[0] as usize] ^ l[3][0],
            Q0[y[1] as usize] ^ l[3][1],
            Q0[y[2] as usize] ^ l[3][2],
            Q1[y[3] as usize] ^ l[3][3],
        ];
    }
    if l.len() >= 3 {
        y = [
            Q1[y[0] as usize] ^ l[2][0],
            Q1[y[1] as usize] ^ l[2][1],
            Q0[y[2] as usize] ^ l[2][2],
            Q0[y[3] as usize] ^ l[2][3],
        ];
    }
    let (l0, l1) = (l[0], l[1]);
    [
        Q1[(Q0[(Q0[y[0] as usize] ^ l1[0]) as usize] ^ l0[0]) as usize],
        Q0[(Q0[(Q1[y[1] as usize] ^ l1[1]) as usize] ^ l0[1]) as usize],
        Q1[(Q1[(Q0[y[2] as usize] ^ l1[2]) as usize] ^ l0[2]) as usize],
        Q0[(Q1[(Q1[y[3] as usize] ^ l1[3]) as usize] ^ l0[3]) as usize],
    ]
}

fn mds_mul(y: [u8; 4]) -> u32 {
    MDS_COL[0][y[0] as usize]
        ^ MDS_COL[1][y[1] as usize]
        ^ MDS_COL[2][y[2] as usize]
        ^ MDS_COL[3][y[3] as usize]
}

/// Twofish with a key of `N` bytes (16, 24 or 32).
#[derive(Clone)]
pub struct Twofish<const N: usize> {
    k: [u32; 40],
    /// The key-dependent S-boxes with the MDS multiply folded in:
    /// `g(x) = s[0][x₀] ^ s[1][x₁] ^ s[2][x₂] ^ s[3][x₃]`.
    s: Box<[[u32; 256]; 4]>,
}

impl<const N: usize> Twofish<N> {
    pub fn new(key: &[u8; N]) -> Self {
        // The specification pads a key up to the next of 128/192/256 bits
        // with zeros.
        let mut padded = [0u8; 32];
        let n = N.min(32);
        padded[..n].copy_from_slice(&key[..n]);
        let kw = if n <= 16 {
            2
        } else if n <= 24 {
            3
        } else {
            4
        };

        let mut me = [[0u8; 4]; 4];
        let mut mo = [[0u8; 4]; 4];
        let mut sv = [[0u8; 4]; 4];
        for i in 0..kw {
            let m = &padded[8 * i..8 * i + 8];
            me[i].copy_from_slice(&m[..4]);
            mo[i].copy_from_slice(&m[4..]);
            // S is used in reverse order: L_i = S_{k-1-i}.
            let dst = &mut sv[kw - 1 - i];
            for (r, d) in RS.iter().zip(dst.iter_mut()) {
                let mut acc = 0u8;
                for (&c, &b) in r.iter().zip(m) {
                    acc ^= gf_mul(c, b, RS_POLY);
                }
                *d = acc;
            }
        }

        let mut k = [0u32; 40];
        for i in 0..20u32 {
            let a = mds_mul(twofish_h_bytes([(2 * i) as u8; 4], &me[..kw]));
            let b = mds_mul(twofish_h_bytes([(2 * i + 1) as u8; 4], &mo[..kw])).rotate_left(8);
            k[2 * i as usize] = a.wrapping_add(b);
            k[2 * i as usize + 1] = a.wrapping_add(b.wrapping_mul(2)).rotate_left(9);
        }

        let mut s = Box::new([[0u32; 256]; 4]);
        for x in 0..256usize {
            let y = twofish_h_bytes([x as u8; 4], &sv[..kw]);
            for j in 0..4 {
                s[j][x] = MDS_COL[j][y[j] as usize];
            }
        }
        Self { k, s }
    }

    fn g(&self, x: u32) -> u32 {
        let b = x.to_le_bytes();
        self.s[0][b[0] as usize]
            ^ self.s[1][b[1] as usize]
            ^ self.s[2][b[2] as usize]
            ^ self.s[3][b[3] as usize]
    }
}

impl<const N: usize> BlockCipher for Twofish<N> {
    const BLOCK_SIZE: usize = 16;
    const KEY_SIZE: usize = N;

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let p = words_le(block);
        let mut r = [
            p[0] ^ self.k[0],
            p[1] ^ self.k[1],
            p[2] ^ self.k[2],
            p[3] ^ self.k[3],
        ];
        for round in 0..16 {
            let t0 = self.g(r[0]);
            let t1 = self.g(r[1].rotate_left(8));
            let f0 = t0.wrapping_add(t1).wrapping_add(self.k[2 * round + 8]);
            let f1 = t0
                .wrapping_add(t1.wrapping_mul(2))
                .wrapping_add(self.k[2 * round + 9]);
            let n2 = (r[2] ^ f0).rotate_right(1);
            let n3 = r[3].rotate_left(1) ^ f1;
            r = [n2, n3, r[0], r[1]];
        }
        // The last round's swap is undone on the way out.
        put_words_le(
            block,
            [
                r[2] ^ self.k[4],
                r[3] ^ self.k[5],
                r[0] ^ self.k[6],
                r[1] ^ self.k[7],
            ],
        );
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let c = words_le(block);
        let mut r = [
            c[2] ^ self.k[6],
            c[3] ^ self.k[7],
            c[0] ^ self.k[4],
            c[1] ^ self.k[5],
        ];
        for round in (0..16).rev() {
            // `r` is the encryption state after `round`'s swap.
            let (a, b) = (r[2], r[3]);
            let t0 = self.g(a);
            let t1 = self.g(b.rotate_left(8));
            let f0 = t0.wrapping_add(t1).wrapping_add(self.k[2 * round + 8]);
            let f1 = t0
                .wrapping_add(t1.wrapping_mul(2))
                .wrapping_add(self.k[2 * round + 9]);
            let o2 = r[0].rotate_left(1) ^ f0;
            let o3 = (r[1] ^ f1).rotate_right(1);
            r = [a, b, o2, o3];
        }
        put_words_le(
            block,
            [
                r[0] ^ self.k[0],
                r[1] ^ self.k[1],
                r[2] ^ self.k[2],
                r[3] ^ self.k[3],
            ],
        );
    }
}

// ----------------------------------------------------------------- CAST-256

fn cast_f1(d: u32, kr: u32, km: u32) -> u32 {
    let i = km.wrapping_add(d).rotate_left(kr).to_be_bytes();
    (S1[i[0] as usize] ^ S2[i[1] as usize])
        .wrapping_sub(S3[i[2] as usize])
        .wrapping_add(S4[i[3] as usize])
}

fn cast_f2(d: u32, kr: u32, km: u32) -> u32 {
    let i = (km ^ d).rotate_left(kr).to_be_bytes();
    (S1[i[0] as usize]
        .wrapping_sub(S2[i[1] as usize])
        .wrapping_add(S3[i[2] as usize]))
        ^ S4[i[3] as usize]
}

fn cast_f3(d: u32, kr: u32, km: u32) -> u32 {
    let i = km.wrapping_sub(d).rotate_left(kr).to_be_bytes();
    (S1[i[0] as usize].wrapping_add(S2[i[1] as usize]) ^ S3[i[2] as usize])
        .wrapping_sub(S4[i[3] as usize])
}

/// CAST-256 (RFC 2612; the kernel's `cast6`) with a key of `N` bytes —
/// 16, 20, 24, 28 or 32.
#[derive(Clone)]
pub struct Cast6<const N: usize> {
    kr: [[u32; 4]; 12],
    km: [[u32; 4]; 12],
}

impl<const N: usize> Cast6<N> {
    pub fn new(key: &[u8; N]) -> Self {
        let mut padded = [0u8; 32];
        let n = N.min(32);
        padded[..n].copy_from_slice(&key[..n]);
        let mut k = [0u32; 8];
        for (w, c) in k.iter_mut().zip(padded.chunks_exact(4)) {
            *w = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }

        let mut cm = 0x5a82_7999u32;
        let mut cr = 19u32;
        let mut kr = [[0u32; 4]; 12];
        let mut km = [[0u32; 4]; 12];
        for i in 0..24 {
            let mut tm = [0u32; 8];
            let mut tr = [0u32; 8];
            for j in 0..8 {
                tm[j] = cm;
                cm = cm.wrapping_add(0x6ed9_eba1);
                tr[j] = cr;
                cr = (cr + 17) & 31;
            }
            // The "forward octave" W over κ = ABCDEFGH = k[0..8].
            k[6] ^= cast_f1(k[7], tr[0], tm[0]);
            k[5] ^= cast_f2(k[6], tr[1], tm[1]);
            k[4] ^= cast_f3(k[5], tr[2], tm[2]);
            k[3] ^= cast_f1(k[4], tr[3], tm[3]);
            k[2] ^= cast_f2(k[3], tr[4], tm[4]);
            k[1] ^= cast_f3(k[2], tr[5], tm[5]);
            k[0] ^= cast_f1(k[1], tr[6], tm[6]);
            k[7] ^= cast_f2(k[0], tr[7], tm[7]);
            if i % 2 == 1 {
                kr[i / 2] = [k[0] & 31, k[2] & 31, k[4] & 31, k[6] & 31];
                km[i / 2] = [k[7], k[5], k[3], k[1]];
            }
        }
        Self { kr, km }
    }

    fn q(&self, i: usize, x: &mut [u32; 4]) {
        let (kr, km) = (&self.kr[i], &self.km[i]);
        x[2] ^= cast_f1(x[3], kr[0], km[0]);
        x[1] ^= cast_f2(x[2], kr[1], km[1]);
        x[0] ^= cast_f3(x[1], kr[2], km[2]);
        x[3] ^= cast_f1(x[0], kr[3], km[3]);
    }

    fn qbar(&self, i: usize, x: &mut [u32; 4]) {
        let (kr, km) = (&self.kr[i], &self.km[i]);
        x[3] ^= cast_f1(x[0], kr[3], km[3]);
        x[0] ^= cast_f3(x[1], kr[2], km[2]);
        x[1] ^= cast_f2(x[2], kr[1], km[1]);
        x[2] ^= cast_f1(x[3], kr[0], km[0]);
    }
}

impl<const N: usize> BlockCipher for Cast6<N> {
    const BLOCK_SIZE: usize = 16;
    const KEY_SIZE: usize = N;

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut x = words_be(block);
        for i in 0..6 {
            self.q(i, &mut x);
        }
        for i in 6..12 {
            self.qbar(i, &mut x);
        }
        put_words_be(block, x);
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut x = words_be(block);
        for i in (6..12).rev() {
            self.q(i, &mut x);
        }
        for i in (0..6).rev() {
            self.qbar(i, &mut x);
        }
        put_words_be(block, x);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn check<C: BlockCipher>(c: &C, pt: &str, ct: &str) {
        let mut b: [u8; 16] = hex(pt).try_into().unwrap();
        c.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), hex(ct), "encrypt");
        c.decrypt_block(&mut b);
        assert_eq!(b.to_vec(), hex(pt), "decrypt");
    }

    fn key<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().unwrap()
    }

    /// The Twofish paper's known-answer vectors (section "Test Vectors",
    /// `ecb_ival.txt`).
    #[test]
    fn twofish_matches_the_paper() {
        let z = "00000000000000000000000000000000";
        check(
            &Twofish::<16>::new(&[0; 16]),
            z,
            "9f589f5cf6122c32b6bfec2f2ae8c35a",
        );
        check(
            &Twofish::<24>::new(&key("0123456789abcdeffedcba98765432100011223344556677")),
            z,
            "cfd1d2e5a9be9cdf501f13b892bd2248",
        );
        check(
            &Twofish::<32>::new(&key(
                "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
            )),
            z,
            "37527be0052334b89f0cfccae87cfa20",
        );
    }

    /// RFC 2612 appendix A.
    #[test]
    fn cast6_matches_rfc2612() {
        let z = "00000000000000000000000000000000";
        check(
            &Cast6::<16>::new(&key("2342bb9efa38542c0af75647f29f615d")),
            z,
            "c842a08972b43d20836c91d1b7530f6b",
        );
        check(
            &Cast6::<24>::new(&key("2342bb9efa38542cbed0ac83940ac298bac77a7717942863")),
            z,
            "1b386c0210dcadcbdd0e41aa08a7a7e8",
        );
        check(
            &Cast6::<32>::new(&key(
                "2342bb9efa38542cbed0ac83940ac2988d7c47ce264908461cc1b5137ae6b604",
            )),
            z,
            "4f6a2038286897b9c9870136553317fa",
        );
    }

    /// Known answers from the Linux 6.8 crypto API (`ecb(serpent)`,
    /// `ecb(twofish)`, `ecb(cast6)` through AF_ALG), key byte `i` =
    /// `7 * i + 3`, plaintext `00 01 … 0f` — every key length dm-crypt
    /// accepts for each cipher.
    #[test]
    fn matches_the_linux_crypto_api() {
        let pt = "000102030405060708090a0b0c0d0e0f";
        check(
            &Serpent::<16>::new(&key("030a11181f262d343b424950575e656c")),
            pt,
            "8d86df6870dd176e06ac079bf156b3c2",
        );
        check(
            &Serpent::<24>::new(&key("030a11181f262d343b424950575e656c737a81888f969da4")),
            pt,
            "697d860f03e6d54bdc3aebf7ec7aa8b7",
        );
        check(
            &Serpent::<32>::new(&key(
                "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
            )),
            pt,
            "87d40bdbb039fac96fa92952635df53d",
        );
        check(
            &Twofish::<16>::new(&key("030a11181f262d343b424950575e656c")),
            pt,
            "9e132a96fdb6b3c3a86c5e0ca5f59164",
        );
        check(
            &Twofish::<24>::new(&key("030a11181f262d343b424950575e656c737a81888f969da4")),
            pt,
            "1ba1d8ae1b960a64311df520f77b5677",
        );
        check(
            &Twofish::<32>::new(&key(
                "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
            )),
            pt,
            "4bd832d84a04dd66eaf9078ecf558067",
        );
        check(
            &Cast6::<16>::new(&key("030a11181f262d343b424950575e656c")),
            pt,
            "9ae98fe6b350d813e00e6332143cb7ad",
        );
        check(
            &Cast6::<20>::new(&key("030a11181f262d343b424950575e656c737a8188")),
            pt,
            "a92b9e0ca1604601f6a030de63d38cbb",
        );
        check(
            &Cast6::<24>::new(&key("030a11181f262d343b424950575e656c737a81888f969da4")),
            pt,
            "e353f02dfdb05f0b718885931361d354",
        );
        check(
            &Cast6::<28>::new(&key(
                "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0",
            )),
            pt,
            "d44a6ea90059a775c96515dde76fba6f",
        );
        check(
            &Cast6::<32>::new(&key(
                "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
            )),
            pt,
            "9343a9d027a6e1e773a1f532133e626f",
        );
    }
}
