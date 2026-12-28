//! Adiantum — the length-preserving wide-block mode dm-crypt offers as
//! `xchacha12,aes-adiantum-plain64` (and `xchacha20,aes-…`).
//!
//! Written from the Adiantum paper (Crowley & Biggers, "Adiantum:
//! length-preserving encryption for entry-level processors", 2018). One
//! sector is a single wide block `P_L ‖ P_R` with a 16-byte `P_R`:
//!
//! ```text
//!   P_M = P_R + H(T, P_L)            (mod 2¹²⁸)
//!   C_M = AES-256(K_E, P_M)
//!   C_L = P_L ⊕ XChaCha(K, C_M ‖ 1)
//!   C_R = C_M − H(T, C_L)
//! ```
//!
//! `H` is NH-then-Poly1305 over the bulk plus a Poly1305 over the length
//! and the tweak `T` (the 32-byte dm-crypt IV). All sub-keys come out of
//! the XChaCha keystream under the user key with nonce `1 ‖ 0…`.

use purecrypto::cipher::{Aes256, BlockCipher, Poly1305};

use crate::Result;

const NH_KEY_WORDS: usize = 268;
const NH_KEY_BYTES: usize = NH_KEY_WORDS * 4;
/// NH hashes the bulk in 1024-byte messages of 16-byte units.
const NH_MESSAGE_BYTES: usize = 1024;
/// Derived key material: AES key, two Poly1305 `r` values, the NH key.
const DERIVED_BYTES: usize = 32 + 16 + 16 + NH_KEY_BYTES;

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn permute(s: &mut [u32; 16], rounds: u32) {
    for _ in 0..rounds / 2 {
        quarter(s, 0, 4, 8, 12);
        quarter(s, 1, 5, 9, 13);
        quarter(s, 2, 6, 10, 14);
        quarter(s, 3, 7, 11, 15);
        quarter(s, 0, 5, 10, 15);
        quarter(s, 1, 6, 11, 12);
        quarter(s, 2, 7, 8, 13);
        quarter(s, 3, 4, 9, 14);
    }
}

fn chacha_state(key: &[u32; 8], tail: [u32; 4]) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[0] = 0x6170_7865;
    s[1] = 0x3320_646e;
    s[2] = 0x7962_2d32;
    s[3] = 0x6b20_6574;
    s[4..12].copy_from_slice(key);
    s[12..].copy_from_slice(&tail);
    s
}

fn le32(b: &[u8]) -> u32 {
    let mut w = [0u8; 4];
    w.copy_from_slice(&b[..4]);
    u32::from_le_bytes(w)
}

/// XOR the XChaCha keystream for `nonce` (24 bytes), from block 0, into
/// `buf`.
fn xchacha_xor(key: &[u32; 8], rounds: u32, nonce: &[u8; 24], buf: &mut [u8]) {
    // HChaCha: the subkey is the first and last rows of the permuted
    // state, with no feed-forward.
    let mut h = chacha_state(
        key,
        [
            le32(&nonce[0..]),
            le32(&nonce[4..]),
            le32(&nonce[8..]),
            le32(&nonce[12..]),
        ],
    );
    permute(&mut h, rounds);
    let mut sub = [0u32; 8];
    sub[..4].copy_from_slice(&h[..4]);
    sub[4..].copy_from_slice(&h[12..]);

    let (n0, n1) = (le32(&nonce[16..]), le32(&nonce[20..]));
    for (counter, chunk) in buf.chunks_mut(64).enumerate() {
        let counter = counter as u64;
        let init = chacha_state(&sub, [counter as u32, (counter >> 32) as u32, n0, n1]);
        let mut s = init;
        permute(&mut s, rounds);
        let mut ks = [0u8; 64];
        for ((o, w), i) in ks.chunks_exact_mut(4).zip(s).zip(init) {
            o.copy_from_slice(&w.wrapping_add(i).to_le_bytes());
        }
        for (b, k) in chunk.iter_mut().zip(ks) {
            *b ^= k;
        }
    }
}

/// A keyed Adiantum instance.
pub(super) struct Adiantum {
    rounds: u32,
    key: [u32; 8],
    aes: Aes256,
    /// Poly1305 key (`r ‖ 0`) for the length-and-tweak hash.
    header_key: [u8; 32],
    /// Poly1305 key (`r ‖ 0`) for the hash over the NH outputs.
    message_key: [u8; 32],
    nh_key: Box<[u32; NH_KEY_WORDS]>,
}

impl Adiantum {
    /// `rounds` is 12 (`xchacha12`) or 20 (`xchacha20`).
    pub(super) fn new(rounds: u32, user_key: &[u8]) -> Result<Self> {
        let user_key: &[u8; 32] = user_key.try_into().map_err(|_| {
            crate::Error::InvalidImage(format!(
                "crypt: adiantum takes a 32-byte key, got {}",
                user_key.len()
            ))
        })?;
        let mut key = [0u32; 8];
        for (w, c) in key.iter_mut().zip(user_key.chunks_exact(4)) {
            *w = le32(c);
        }
        let mut derived = vec![0u8; DERIVED_BYTES];
        let mut nonce = [0u8; 24];
        nonce[0] = 1;
        xchacha_xor(&key, rounds, &nonce, &mut derived);

        let mut aes_key = [0u8; 32];
        aes_key.copy_from_slice(&derived[..32]);
        let mut header_key = [0u8; 32];
        header_key[..16].copy_from_slice(&derived[32..48]);
        let mut message_key = [0u8; 32];
        message_key[..16].copy_from_slice(&derived[48..64]);
        let mut nh_key = Box::new([0u32; NH_KEY_WORDS]);
        for (w, c) in nh_key.iter_mut().zip(derived[64..].chunks_exact(4)) {
            *w = le32(c);
        }
        derived.fill(0);
        Ok(Self {
            rounds,
            key,
            aes: Aes256::new(&aes_key),
            header_key,
            message_key,
            nh_key,
        })
    }

    /// NH over one message of whole 16-byte units (at most 1024 bytes).
    fn nh(&self, msg: &[u8]) -> [u8; 32] {
        let mut sums = [0u64; 4];
        for (unit, key) in msg.chunks_exact(16).zip(self.nh_key.windows(16).step_by(4)) {
            let m = [
                le32(&unit[0..]),
                le32(&unit[4..]),
                le32(&unit[8..]),
                le32(&unit[12..]),
            ];
            for (pass, sum) in sums.iter_mut().enumerate() {
                let k = &key[4 * pass..4 * pass + 4];
                *sum = sum
                    .wrapping_add(
                        (m[0].wrapping_add(k[0]) as u64) * (m[2].wrapping_add(k[2]) as u64),
                    )
                    .wrapping_add(
                        (m[1].wrapping_add(k[1]) as u64) * (m[3].wrapping_add(k[3]) as u64),
                    );
            }
        }
        let mut out = [0u8; 32];
        for (o, s) in out.chunks_exact_mut(8).zip(sums) {
            o.copy_from_slice(&s.to_le_bytes());
        }
        out
    }

    /// `H(T, L)` as a little-endian 128-bit integer.
    fn hash(&self, tweak: &[u8; 32], bulk: &[u8]) -> u128 {
        let mut header = Poly1305::new(&self.header_key);
        let mut len_block = [0u8; 16];
        len_block[..8].copy_from_slice(&(bulk.len() as u64 * 8).to_le_bytes());
        header.update(&len_block);
        header.update(tweak);
        let header = u128::from_le_bytes(header.finish());

        let mut message = Poly1305::new(&self.message_key);
        for chunk in bulk.chunks(NH_MESSAGE_BYTES) {
            if chunk.len().is_multiple_of(16) {
                message.update(&self.nh(chunk));
            } else {
                // Only the last message can be ragged; zero-pad it to a
                // whole unit.
                let mut padded = [0u8; NH_MESSAGE_BYTES];
                padded[..chunk.len()].copy_from_slice(chunk);
                let n = chunk.len().div_ceil(16) * 16;
                message.update(&self.nh(&padded[..n]));
            }
        }
        let message = u128::from_le_bytes(message.finish());
        header.wrapping_add(message)
    }

    fn nonce(middle: &[u8; 16]) -> [u8; 24] {
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(middle);
        nonce[16] = 1;
        nonce
    }

    /// Encrypt one sector (`data.len() ≥ 16`) under `tweak`.
    pub(super) fn encrypt(&self, tweak: &[u8; 32], data: &mut [u8]) {
        let Some(split) = data.len().checked_sub(16) else {
            return;
        };
        let (left, right) = data.split_at_mut(split);
        let mut r = [0u8; 16];
        r.copy_from_slice(right);
        let mut middle = u128::from_le_bytes(r)
            .wrapping_add(self.hash(tweak, left))
            .to_le_bytes();
        self.aes.encrypt_block(&mut middle);
        xchacha_xor(&self.key, self.rounds, &Self::nonce(&middle), left);
        let out = u128::from_le_bytes(middle).wrapping_sub(self.hash(tweak, left));
        right.copy_from_slice(&out.to_le_bytes());
    }

    /// Decrypt one sector (`data.len() ≥ 16`) under `tweak`.
    pub(super) fn decrypt(&self, tweak: &[u8; 32], data: &mut [u8]) {
        let Some(split) = data.len().checked_sub(16) else {
            return;
        };
        let (left, right) = data.split_at_mut(split);
        let mut r = [0u8; 16];
        r.copy_from_slice(right);
        let mut middle = u128::from_le_bytes(r)
            .wrapping_add(self.hash(tweak, left))
            .to_le_bytes();
        xchacha_xor(&self.key, self.rounds, &Self::nonce(&middle), left);
        self.aes.decrypt_block(&mut middle);
        let out = u128::from_le_bytes(middle).wrapping_sub(self.hash(tweak, left));
        right.copy_from_slice(&out.to_le_bytes());
    }
}

impl Drop for Adiantum {
    fn drop(&mut self) {
        self.key.fill(0);
        self.header_key.fill(0);
        self.message_key.fill(0);
        self.nh_key.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// XChaCha20 is the 20-round instance of the same construction;
    /// `purecrypto` implements it independently (draft-irtf-cfrg-xchacha),
    /// so agreeing with it checks the HChaCha/counter plumbing that the
    /// 12-round variant shares.
    #[test]
    fn xchacha_core_matches_purecrypto_xchacha20() {
        let key_bytes: [u8; 32] = core::array::from_fn(|i| (i * 5 + 1) as u8);
        let nonce: [u8; 24] = core::array::from_fn(|i| (i * 3 + 7) as u8);
        let mut key = [0u32; 8];
        for (w, c) in key.iter_mut().zip(key_bytes.chunks_exact(4)) {
            *w = le32(c);
        }
        let mut ours = [0u8; 200];
        xchacha_xor(&key, 20, &nonce, &mut ours);
        let mut theirs = [0u8; 200];
        purecrypto::cipher::XChaCha20::new(&key_bytes)
            .apply_keystream(&nonce, 0, &mut theirs)
            .unwrap();
        assert_eq!(ours, theirs);
    }

    #[test]
    fn round_trips_and_diffuses() {
        let a = Adiantum::new(12, &[7u8; 32]).unwrap();
        let mut tweak = [0u8; 32];
        tweak[0] = 9;
        let plain: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let mut buf = plain.clone();
        a.encrypt(&tweak, &mut buf);
        assert_ne!(buf, plain);
        let mut flipped = plain.clone();
        flipped[0] ^= 1;
        a.encrypt(&tweak, &mut flipped);
        // A wide-block mode changes the whole sector for a one-bit change.
        assert_ne!(buf[4000..], flipped[4000..]);
        a.decrypt(&tweak, &mut buf);
        assert_eq!(buf, plain);
    }
}
