//! Sector-addressed disk encryption — the cipher engine shared by LUKS
//! and qcow2.
//!
//! Full-disk encryption schemes all have the same shape: the volume is cut
//! into fixed-size *sectors*, each sector is encrypted independently, and
//! the sector's index feeds an *IV generator* so identical plaintext at
//! different offsets encrypts differently. dm-crypt (and therefore LUKS)
//! spells the whole arrangement as one string:
//!
//! ```text
//!     aes    -    xts   -   plain64
//!     ^^^         ^^^       ^^^^^^^
//!     cipher      mode      IV generator
//! ```
//!
//! [`CipherSpec::parse`] turns that string into a spec, and
//! [`SectorCipher::new`] keys it. From then on the caller works in whole
//! sectors: [`SectorCipher::decrypt`] and [`SectorCipher::encrypt`] take a
//! buffer of *n* consecutive sectors plus the index of the first one.
//!
//! ## What is implemented
//!
//! - **Ciphers** — `aes`, `camellia`, `aria` (128/192/256-bit keys), `sm4`
//!   (128), `serpent` and `twofish` (128/192/256), `cast6` (128–256 in
//!   32-bit steps): 128-bit blocks. `cast5` (40–128-bit keys), `blowfish`
//!   (32–448), `des3_ede` (192) and `des` (64): 64-bit blocks, so no XTS
//!   or LRW. Serpent, Twofish and CAST-256 live in [`super::ciphers`]; the
//!   rest come from `purecrypto`.
//! - **Modes** — `xts` (the key is split in half into a data key and a
//!   tweak key), `cbc`, `pcbc`, `ctr`, `ecb`, `lrw` (the last 16 key bytes
//!   are the tweak key) and `adiantum` (`xchacha12,aes` or
//!   `xchacha20,aes`, 256-bit key).
//! - **IV generators** — `plain`, `plain64`, `plain64be`, `benbi`, `null`,
//!   `essiv:<hash>`, `eboiv`, and the two that also touch the data:
//!   `lmk` (loop-AES; the IV is an MD5 over the sector's own plaintext)
//!   and `tcw` (TrueCrypt; an IV seed and a whitening value ride at the
//!   end of the key). Under XTS the generated IV *is* the tweak block, as
//!   in dm-crypt — so `aes-xts-plain64` is the bare sector index, while
//!   `aes-xts-plain` wraps at 2^32 sectors.
//! - **Multi-key** — `aes:64-cbc-lmk`: the key is cut into that many equal
//!   parts and sector `n` uses part `n mod count`.
//! - The kernel's `capi:` spelling for the same things
//!   (`capi:xts(aes)-plain64`).
//!
//! ## Integrity
//!
//! None of these modes authenticate. A corrupted or tampered sector
//! decrypts to garbage rather than failing — exactly as it does under
//! dm-crypt. Authenticated volumes (`--integrity`) are a different engine:
//! see [`super::aead`].

use purecrypto::cipher::{
    Aes128, Aes192, Aes256, Aria128, Aria192, Aria256, BlockCipher, BlockCipher64, Blowfish,
    Camellia128, Camellia192, Camellia256, Cast5, Des, Sm4, TdesEde3,
};
use purecrypto::hash::HashAlgorithm;

use super::adiantum::Adiantum;
use super::ciphers::{Cast6, Serpent, Twofish};
use super::hash;
use crate::Result;

/// The block cipher underneath the mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    /// AES (Rijndael), 128/192/256-bit keys. The cryptsetup default.
    Aes,
    /// Camellia, 128/192/256-bit keys.
    Camellia,
    /// ARIA, 128/192/256-bit keys.
    Aria,
    /// SM4, 128-bit keys only.
    Sm4,
    /// Serpent, 128/192/256-bit keys.
    Serpent,
    /// Twofish, 128/192/256-bit keys.
    Twofish,
    /// CAST-256 (`cast6`), 128/160/192/224/256-bit keys.
    Cast6,
    /// CAST-128 (`cast5`), 40–128-bit keys, 64-bit block.
    Cast5,
    /// Blowfish, 32–448-bit keys, 64-bit block.
    Blowfish,
    /// Three-key triple DES (`des3_ede`), 192-bit keys, 64-bit block.
    Des3Ede,
    /// Single DES, 64-bit keys, 64-bit block.
    Des,
    /// `xchacha12,aes` — the stream/block cipher pair of
    /// [`Mode::Adiantum`].
    XChaCha12Aes,
    /// `xchacha20,aes` — Adiantum with the 20-round stream cipher.
    XChaCha20Aes,
}

impl Algo {
    fn name(self) -> &'static str {
        match self {
            Algo::Aes => "aes",
            Algo::Camellia => "camellia",
            Algo::Aria => "aria",
            Algo::Sm4 => "sm4",
            Algo::Serpent => "serpent",
            Algo::Twofish => "twofish",
            Algo::Cast6 => "cast6",
            Algo::Cast5 => "cast5",
            Algo::Blowfish => "blowfish",
            Algo::Des3Ede => "des3_ede",
            Algo::Des => "des",
            Algo::XChaCha12Aes => "xchacha12,aes",
            Algo::XChaCha20Aes => "xchacha20,aes",
        }
    }

    /// Cipher block size in bytes.
    fn block_bytes(self) -> usize {
        match self {
            Algo::Cast5 | Algo::Blowfish | Algo::Des3Ede | Algo::Des => 8,
            _ => 16,
        }
    }

    /// Whether the cipher takes a key of `n` bytes.
    fn takes_key(self, n: usize) -> bool {
        match self {
            Algo::Aes | Algo::Camellia | Algo::Aria | Algo::Serpent | Algo::Twofish => {
                matches!(n, 16 | 24 | 32)
            }
            Algo::Sm4 => n == 16,
            Algo::Cast6 => matches!(n, 16 | 20 | 24 | 28 | 32),
            Algo::Cast5 => (5..=16).contains(&n),
            Algo::Blowfish => (4..=56).contains(&n),
            Algo::Des3Ede => n == 24,
            Algo::Des => n == 8,
            Algo::XChaCha12Aes | Algo::XChaCha20Aes => n == 32,
        }
    }
}

/// Chaining mode applied within a sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// XEX-based tweaked codebook with ciphertext stealing (IEEE 1619).
    /// Consumes *twice* the cipher's key length: the first half keys the
    /// data cipher, the second half the tweak cipher.
    Xts,
    /// Cipher block chaining, restarted at every sector with the IV the
    /// generator produces.
    Cbc,
    /// Counter mode, seeded per sector from the IV generator.
    Ctr,
    /// Raw ECB — no IV at all. Present because dm-crypt accepts it; it
    /// leaks plaintext equality between blocks and should not be chosen
    /// for anything new.
    Ecb,
    /// Liskov–Rivest–Wagner tweaked codebook (IEEE P1619 draft 4): block
    /// `j` is whitened with `K2 ⊗ (IV + j)` in GF(2¹²⁸). The last 16 key
    /// bytes are `K2`.
    Lrw,
    /// Propagating CBC: the chain value is `P ⊕ C` of the previous block.
    Pcbc,
    /// Adiantum — one wide block per sector. See [`super::adiantum`].
    Adiantum,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Xts => "xts",
            Mode::Cbc => "cbc",
            Mode::Ctr => "ctr",
            Mode::Ecb => "ecb",
            Mode::Lrw => "lrw",
            Mode::Pcbc => "pcbc",
            Mode::Adiantum => "adiantum",
        }
    }
}

/// How the per-sector IV is derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IvGen {
    /// 32-bit little-endian sector index in the first 4 bytes, rest zero.
    Plain,
    /// 64-bit little-endian sector index in the first 8 bytes, rest zero.
    Plain64,
    /// 64-bit big-endian sector index in the *last* 8 bytes, rest zero.
    Plain64Be,
    /// `(sector << shift) + 1` big-endian in the last 8 bytes, where
    /// `shift = log2(sector_size / block_size)`. Numbers each cipher block
    /// of the volume from 1 rather than each sector.
    Benbi,
    /// All-zero IV.
    Null,
    /// Encrypted salt-sector IV: `IV = E_salt(plain64)` where the salt key
    /// is `hash(master_key)`. The digest length therefore has to be a legal
    /// key length for the cipher — `essiv:sha256` with AES, in practice.
    Essiv(HashAlgorithm),
    /// loop-AES "LMK": the IV is a padding-less MD5 over the sector's own
    /// plaintext (bytes 16‥512), the sector number and, with an odd key
    /// count, a seed taken from the end of the key. 512-byte sectors only.
    Lmk,
    /// TrueCrypt "TCW": `IV = seed ⊕ sector`, and the ciphertext is
    /// whitened with a CRC-folded per-sector value. The seed and the
    /// 16-byte whitening value are the tail of the key. 512-byte sectors
    /// only.
    Tcw,
    /// BitLocker's encrypted byte-offset IV: `E_K(sector × sector_size)`.
    Eboiv,
}

impl IvGen {
    fn name(self) -> String {
        match self {
            IvGen::Plain => "plain".into(),
            IvGen::Plain64 => "plain64".into(),
            IvGen::Plain64Be => "plain64be".into(),
            IvGen::Benbi => "benbi".into(),
            IvGen::Null => "null".into(),
            IvGen::Essiv(h) => format!("essiv:{}", h.name()),
            IvGen::Lmk => "lmk".into(),
            IvGen::Tcw => "tcw".into(),
            IvGen::Eboiv => "eboiv".into(),
        }
    }
}

/// Bytes of TrueCrypt whitening at the very end of a `tcw` key.
const TCW_WHITENING_BYTES: usize = 16;
/// Most keys a multi-key spec may name. dm-crypt takes any power of two;
/// loop-AES, the only user, has 64.
const MAX_KEY_COUNT: usize = 1024;

/// A parsed `cipher-mode-ivgen` specification plus its key length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherSpec {
    pub algo: Algo,
    pub mode: Mode,
    pub ivgen: IvGen,
    /// Total key length in bytes, as the container records it. For XTS
    /// this counts *both* halves; for LRW it includes the 16-byte tweak
    /// key; for `tcw` the IV seed and whitening; for a multi-key spec
    /// every part.
    pub key_bytes: usize,
    /// Number of cipher keys the key is cut into (`aes:64-cbc-lmk` → 64);
    /// 1 for every ordinary spec. A power of two.
    pub key_count: usize,
}

fn unknown(what: &str, name: &str, spec: &str) -> crate::Error {
    crate::Error::Unsupported(format!("crypt: unknown {what} `{name}` in spec `{spec}`"))
}

impl CipherSpec {
    /// Parse a dm-crypt cipher string — `"aes-xts-plain64"`,
    /// `"aes-cbc-essiv:sha256"`, `"aes-ecb"`, `"aes:64-cbc-lmk"`,
    /// `"capi:xts(aes)-plain64"` — together with the key length the
    /// container declares.
    ///
    /// LUKS1 splits the string in two on disk (`cipher-name` = `"aes"`,
    /// `cipher-mode` = `"xts-plain64"`); join them with a `-` and pass the
    /// result here. LUKS2 and qcow2 already store it joined.
    pub fn parse(spec: &str, key_bytes: usize) -> Result<Self> {
        let (cipher, mode, ivspec) = match spec.strip_prefix("capi:") {
            Some(capi) => {
                // `mode(cipher)-ivgen`; a bare `cipher` has no mode.
                let (api, iv) = match capi.rfind(")-") {
                    Some(p) => (&capi[..p + 1], &capi[p + 2..]),
                    None => (capi, ""),
                };
                match api.split_once('(') {
                    Some((mode, rest)) => (rest.strip_suffix(')').unwrap_or(rest), mode, iv),
                    None => (api, "ecb", iv),
                }
            }
            None => {
                let (cipher, rest) = spec.split_once('-').unwrap_or((spec, ""));
                // Everything after the mode is the IV generator, which may
                // itself carry options (`essiv:sha256`).
                let (mode, iv) = rest.split_once('-').unwrap_or((rest, ""));
                (cipher, mode, iv)
            }
        };

        // `aes:64` — a multi-key cipher.
        let (cipher, key_count) = match cipher.split_once(':') {
            Some((c, n)) => {
                let n: usize = n.parse().map_err(|_| {
                    crate::Error::InvalidImage(format!(
                        "crypt: bad key count `{n}` in spec `{spec}`"
                    ))
                })?;
                if !n.is_power_of_two() || n > MAX_KEY_COUNT {
                    return Err(crate::Error::InvalidImage(format!(
                        "crypt: key count {n} in spec `{spec}` is not a power of two \
                         up to {MAX_KEY_COUNT}"
                    )));
                }
                (c, n)
            }
            None => (cipher, 1),
        };

        let algo = match cipher {
            "aes" => Algo::Aes,
            "camellia" => Algo::Camellia,
            "aria" => Algo::Aria,
            "sm4" => Algo::Sm4,
            "serpent" => Algo::Serpent,
            "twofish" => Algo::Twofish,
            "cast6" => Algo::Cast6,
            "cast5" => Algo::Cast5,
            "blowfish" => Algo::Blowfish,
            "des3_ede" => Algo::Des3Ede,
            "des" => Algo::Des,
            "xchacha12,aes" => Algo::XChaCha12Aes,
            "xchacha20,aes" => Algo::XChaCha20Aes,
            "anubis" | "khazad" | "tea" | "xtea" | "xeta" | "seed" | "fcrypt" | "arc4"
            | "tnepres" => {
                return Err(crate::Error::Unsupported(format!(
                    "crypt: cipher `{cipher}` is not implemented"
                )));
            }
            other => return Err(unknown("cipher", other, spec)),
        };

        let mode = match mode {
            "xts" => Mode::Xts,
            "cbc" => Mode::Cbc,
            "ctr" => Mode::Ctr,
            "ecb" => Mode::Ecb,
            "lrw" => Mode::Lrw,
            "pcbc" => Mode::Pcbc,
            "adiantum" => Mode::Adiantum,
            "xex" | "cts" | "cfb" | "ofb" | "hctr2" | "keywrap" => {
                return Err(crate::Error::Unsupported(format!(
                    "crypt: mode `{mode}` is not implemented"
                )));
            }
            other => return Err(unknown("mode", other, spec)),
        };

        // ECB takes no IV generator; every other mode requires one, except
        // XTS, where a missing one means the plain64 tweak (the bare sector
        // index) that `aes-xts` has always meant here.
        let ivgen = match ivspec {
            "" if mode == Mode::Ecb => IvGen::Null,
            "" if mode == Mode::Xts => IvGen::Plain64,
            "" => {
                return Err(crate::Error::InvalidImage(format!(
                    "crypt: spec `{spec}` names mode `{}` but no IV generator",
                    mode.name()
                )));
            }
            "plain" => IvGen::Plain,
            "plain64" => IvGen::Plain64,
            "plain64be" => IvGen::Plain64Be,
            "benbi" => IvGen::Benbi,
            "null" => IvGen::Null,
            "lmk" => IvGen::Lmk,
            "tcw" => IvGen::Tcw,
            "eboiv" => IvGen::Eboiv,
            "random" => {
                return Err(crate::Error::Unsupported(format!(
                    "crypt: spec `{spec}` uses a random IV, which only an authenticated \
                     (integrity) volume can store"
                )));
            }
            other => match other.strip_prefix("essiv:") {
                Some(h) => IvGen::Essiv(hash::parse(h)?),
                None => return Err(unknown("IV generator", other, spec)),
            },
        };

        let spec = Self {
            algo,
            mode,
            ivgen,
            key_bytes,
            key_count,
        };
        spec.layout()?;
        Ok(spec)
    }

    /// Render back to the dm-crypt string this spec parsed from.
    pub fn to_spec_string(&self) -> String {
        let cipher = if self.key_count > 1 {
            format!("{}:{}", self.algo.name(), self.key_count)
        } else {
            self.algo.name().to_owned()
        };
        match self.mode {
            Mode::Ecb => format!("{cipher}-ecb"),
            _ => format!("{cipher}-{}-{}", self.mode.name(), self.ivgen.name()),
        }
    }

    /// IV length the mode takes, in bytes.
    fn iv_bytes(&self) -> usize {
        match self.mode {
            Mode::Ecb => 0,
            Mode::Xts | Mode::Lrw => 16,
            Mode::Adiantum => 32,
            Mode::Cbc | Mode::Pcbc | Mode::Ctr => self.algo.block_bytes(),
        }
    }

    /// Block size the kernel's transform reports, which is what `benbi`
    /// counts in: CTR is a stream cipher there (1 byte).
    fn transform_block_bytes(&self) -> usize {
        match self.mode {
            Mode::Ctr => 1,
            _ => self.algo.block_bytes(),
        }
    }

    /// Check the pieces fit together and work out how the key is cut up.
    fn layout(&self) -> Result<KeyLayout> {
        let bad = |why: String| {
            Err(crate::Error::InvalidImage(format!(
                "crypt: `{}`: {why}",
                self.to_spec_string()
            )))
        };
        let adiantum_algo = matches!(self.algo, Algo::XChaCha12Aes | Algo::XChaCha20Aes);
        if adiantum_algo != (self.mode == Mode::Adiantum) {
            return bad("adiantum pairs only with xchacha12,aes or xchacha20,aes".into());
        }
        if matches!(self.mode, Mode::Xts | Mode::Lrw) && self.algo.block_bytes() != 16 {
            return bad(format!("{} needs a 128-bit block cipher", self.mode.name()));
        }
        match self.ivgen {
            IvGen::Lmk | IvGen::Eboiv
                if self.mode != Mode::Cbc || self.algo.block_bytes() != 16 =>
            {
                return bad("this IV generator needs CBC over a 128-bit block cipher".into());
            }
            IvGen::Tcw if self.mode != Mode::Cbc => {
                return bad("tcw needs CBC".into());
            }
            IvGen::Essiv(_) if matches!(self.mode, Mode::Ecb | Mode::Adiantum) => {
                return bad("essiv needs an IV the size of one cipher block".into());
            }
            _ => {}
        }
        if self.key_count == 0 || !self.key_count.is_power_of_two() {
            return bad(format!(
                "key count {} is not a power of two",
                self.key_count
            ));
        }

        // What rides behind the cipher keys.
        let extra = match self.ivgen {
            IvGen::Tcw => self.iv_bytes() + TCW_WHITENING_BYTES,
            // loop-AES v3: one more key part than ciphers, used as the
            // IV seed.
            IvGen::Lmk if !self.key_bytes.is_multiple_of(self.key_count) => {
                self.key_bytes / (self.key_count + 1)
            }
            _ => 0,
        };
        let Some(keys) = self.key_bytes.checked_sub(extra) else {
            return bad(format!("a {}-byte key is too short", self.key_bytes));
        };
        if keys == 0 || !keys.is_multiple_of(self.key_count) {
            return bad(format!(
                "a {}-byte key does not divide into {} parts",
                self.key_bytes, self.key_count
            ));
        }
        let part = keys / self.key_count;
        let cipher_key = match self.mode {
            Mode::Xts => {
                if !part.is_multiple_of(2) {
                    return bad(format!("XTS needs an even key length, got {part} bytes"));
                }
                part / 2
            }
            Mode::Lrw => match part.checked_sub(16) {
                Some(k) => k,
                None => return bad(format!("a {part}-byte key has no room for the LRW tweak")),
            },
            _ => part,
        };
        if !self.algo.takes_key(cipher_key) {
            return bad(format!(
                "{} does not take a {cipher_key}-byte key (total key length {})",
                self.algo.name(),
                self.key_bytes
            ));
        }
        Ok(KeyLayout { part, extra })
    }
}

/// How a spec's key bytes are divided.
struct KeyLayout {
    /// Length of each of the `key_count` leading parts.
    part: usize,
    /// Length of the tail after them (IV seed, whitening).
    extra: usize,
}

/// A keyed block cipher behind one vtable, whatever its block size. The
/// methods take whole blocks.
trait Blk: Send + Sync {
    fn encrypt(&self, blocks: &mut [u8]);
    fn decrypt(&self, blocks: &mut [u8]);
}

struct B16<C>(C);
struct B8<C>(C);

impl<C: BlockCipher + Send + Sync> Blk for B16<C> {
    fn encrypt(&self, blocks: &mut [u8]) {
        let whole = blocks.len() / 16 * 16;
        self.0.encrypt_blocks(&mut blocks[..whole]);
    }
    fn decrypt(&self, blocks: &mut [u8]) {
        let whole = blocks.len() / 16 * 16;
        self.0.decrypt_blocks(&mut blocks[..whole]);
    }
}

impl<C: BlockCipher64 + Send + Sync> Blk for B8<C> {
    fn encrypt(&self, blocks: &mut [u8]) {
        let (blocks, _) = blocks.as_chunks_mut::<8>();
        for b in blocks {
            self.0.encrypt_block(b);
        }
    }
    fn decrypt(&self, blocks: &mut [u8]) {
        let (blocks, _) = blocks.as_chunks_mut::<8>();
        for b in blocks {
            self.0.decrypt_block(b);
        }
    }
}

/// Key `algo` with `key`.
fn make_block(algo: Algo, key: &[u8]) -> Result<Box<dyn Blk>> {
    fn arr<const N: usize>(key: &[u8]) -> Option<&[u8; N]> {
        key.try_into().ok()
    }
    macro_rules! b16 {
        ($ty:ty) => {
            arr(key).map(|k| Box::new(B16(<$ty>::new(k))) as Box<dyn Blk>)
        };
    }
    let block = match (algo, key.len()) {
        (Algo::Aes, 16) => b16!(Aes128),
        (Algo::Aes, 24) => b16!(Aes192),
        (Algo::Aes, 32) => b16!(Aes256),
        (Algo::Camellia, 16) => b16!(Camellia128),
        (Algo::Camellia, 24) => b16!(Camellia192),
        (Algo::Camellia, 32) => b16!(Camellia256),
        (Algo::Aria, 16) => b16!(Aria128),
        (Algo::Aria, 24) => b16!(Aria192),
        (Algo::Aria, 32) => b16!(Aria256),
        (Algo::Sm4, 16) => b16!(Sm4),
        (Algo::Serpent, 16) => b16!(Serpent<16>),
        (Algo::Serpent, 24) => b16!(Serpent<24>),
        (Algo::Serpent, 32) => b16!(Serpent<32>),
        (Algo::Twofish, 16) => b16!(Twofish<16>),
        (Algo::Twofish, 24) => b16!(Twofish<24>),
        (Algo::Twofish, 32) => b16!(Twofish<32>),
        (Algo::Cast6, 16) => b16!(Cast6<16>),
        (Algo::Cast6, 20) => b16!(Cast6<20>),
        (Algo::Cast6, 24) => b16!(Cast6<24>),
        (Algo::Cast6, 28) => b16!(Cast6<28>),
        (Algo::Cast6, 32) => b16!(Cast6<32>),
        (Algo::Cast5, 5..=16) => Cast5::try_new(key)
            .ok()
            .map(|c| Box::new(B8(c)) as Box<dyn Blk>),
        (Algo::Blowfish, 4..=56) => Blowfish::try_new(key)
            .ok()
            .map(|c| Box::new(B8(c)) as Box<dyn Blk>),
        (Algo::Des3Ede, 24) => arr(key).map(|k| Box::new(B8(TdesEde3::new(k))) as Box<dyn Blk>),
        (Algo::Des, 8) => arr(key).map(|k| Box::new(B8(Des::new(k))) as Box<dyn Blk>),
        _ => None,
    };
    block.ok_or_else(|| {
        crate::Error::InvalidImage(format!(
            "crypt: {} does not take a {}-byte key",
            algo.name(),
            key.len()
        ))
    })
}

/// Multiply in GF(2¹²⁸) with the block read as a big-endian integer whose
/// bit `i` is the coefficient of `xⁱ`, modulo `x¹²⁸ + x⁷ + x² + x + 1` —
/// the representation LRW uses.
fn gf128_double(a: u128) -> u128 {
    (a << 1) ^ if a >> 127 != 0 { 0x87 } else { 0 }
}

fn gf128_mul(a: u128, mut b: u128) -> u128 {
    let mut a = a;
    let mut r = 0u128;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = gf128_double(a);
        b >>= 1;
    }
    r
}

/// One keyed transform (a multi-key spec has several).
enum Keyed {
    Xts {
        data: Box<dyn Blk>,
        tweak: Box<dyn Blk>,
    },
    /// CBC, PCBC, CTR or ECB — whichever the spec's mode says.
    Chain(Box<dyn Blk>),
    Lrw {
        block: Box<dyn Blk>,
        key2: u128,
        /// `inc[k] = K2 ⊗ (2^(k+1) − 1)`: what to XOR into the tweak when
        /// the block index goes from one ending in `k` one-bits to the
        /// next.
        inc: Box<[u128; 128]>,
    },
    Adiantum(Box<Adiantum>),
}

struct Tfm {
    keyed: Keyed,
    /// ESSIV salt cipher, keyed with `hash(this transform's key)`.
    essiv: Option<Box<dyn Blk>>,
}

/// A generated IV: up to 32 bytes, of which the mode's IV length is used.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Iv {
    buf: [u8; 32],
    len: usize,
}

impl std::ops::Deref for Iv {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// TrueCrypt IV seed and whitening.
struct Tcw {
    iv_seed: [u8; 16],
    whitening: [u8; TCW_WHITENING_BYTES],
}

/// Keyed engine over one [`CipherSpec`], addressed in whole sectors.
pub struct SectorCipher {
    spec: CipherSpec,
    sector_size: u32,
    /// `key_count` transforms; sector `n` uses `n mod key_count`.
    tfms: Vec<Tfm>,
    /// loop-AES v3 IV seed (the 65th key), zero-padded to an MD5 block.
    lmk_seed: Option<[u8; 64]>,
    tcw: Option<Tcw>,
    /// `log2(sector_size / block_size)` — the `benbi` generator's shift.
    benbi_shift: u32,
}

impl std::fmt::Debug for SectorCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SectorCipher")
            .field("spec", &self.spec.to_spec_string())
            .field("key_bytes", &self.spec.key_bytes)
            .field("sector_size", &self.sector_size)
            .finish()
    }
}

impl Drop for SectorCipher {
    fn drop(&mut self) {
        if let Some(s) = &mut self.lmk_seed {
            s.fill(0);
        }
        if let Some(t) = &mut self.tcw {
            t.iv_seed.fill(0);
            t.whitening.fill(0);
        }
    }
}

impl SectorCipher {
    /// Key the engine. `key.len()` must equal `spec.key_bytes`, and
    /// `sector_size` must be a power of two of at least 16 bytes (the
    /// largest cipher block size).
    pub fn new(spec: CipherSpec, key: &[u8], sector_size: u32) -> Result<Self> {
        if key.len() != spec.key_bytes {
            return Err(crate::Error::InvalidImage(format!(
                "crypt: key is {} bytes, spec declares {}",
                key.len(),
                spec.key_bytes
            )));
        }
        if !sector_size.is_power_of_two() || sector_size < 16 {
            return Err(crate::Error::InvalidImage(format!(
                "crypt: sector size {sector_size} must be a power of two ≥ 16"
            )));
        }
        if matches!(spec.ivgen, IvGen::Lmk | IvGen::Tcw) && sector_size != 512 {
            return Err(crate::Error::InvalidImage(format!(
                "crypt: `{}` works on 512-byte sectors only, not {sector_size}",
                spec.to_spec_string()
            )));
        }
        if spec.mode == Mode::Adiantum && sector_size < 32 {
            return Err(crate::Error::InvalidImage(format!(
                "crypt: adiantum needs sectors of at least 32 bytes, not {sector_size}"
            )));
        }
        let layout = spec.layout()?;
        let (parts, tail) = key.split_at(layout.part * spec.key_count);

        let mut tfms = Vec::with_capacity(spec.key_count);
        for part in parts.chunks_exact(layout.part) {
            let keyed = match spec.mode {
                Mode::Xts => {
                    let (d, t) = part.split_at(part.len() / 2);
                    Keyed::Xts {
                        data: make_block(spec.algo, d)?,
                        tweak: make_block(spec.algo, t)?,
                    }
                }
                Mode::Lrw => {
                    let (k1, k2) = part.split_at(part.len() - 16);
                    let mut k2b = [0u8; 16];
                    k2b.copy_from_slice(k2);
                    let key2 = u128::from_be_bytes(k2b);
                    let mut inc = Box::new([0u128; 128]);
                    let mut power = key2;
                    let mut acc = 0u128;
                    for slot in inc.iter_mut() {
                        acc ^= power;
                        *slot = acc;
                        power = gf128_double(power);
                    }
                    Keyed::Lrw {
                        block: make_block(spec.algo, k1)?,
                        key2,
                        inc,
                    }
                }
                Mode::Adiantum => {
                    let rounds = if spec.algo == Algo::XChaCha12Aes {
                        12
                    } else {
                        20
                    };
                    Keyed::Adiantum(Box::new(Adiantum::new(rounds, part)?))
                }
                Mode::Cbc | Mode::Pcbc | Mode::Ctr | Mode::Ecb => {
                    Keyed::Chain(make_block(spec.algo, part)?)
                }
            };
            // ESSIV keys a second cipher instance with the digest of the
            // key, so the digest length has to be a legal key length for
            // the algorithm. Under XTS (and LRW) the salt cipher takes
            // the digest of the whole transform key.
            let essiv = match spec.ivgen {
                IvGen::Essiv(h) => {
                    let salt = h.digest(part);
                    Some(make_block(spec.algo, salt.as_slice()).map_err(|_| {
                        crate::Error::Unsupported(format!(
                            "crypt: essiv:{} yields a {}-byte salt key, which {} does not accept",
                            h.name(),
                            salt.len(),
                            spec.algo.name()
                        ))
                    })?)
                }
                _ => None,
            };
            tfms.push(Tfm { keyed, essiv });
        }

        let mut lmk_seed = None;
        let mut tcw = None;
        match spec.ivgen {
            IvGen::Lmk if layout.extra > 0 => {
                // The kernel copies one MD5 digest's worth of the extra
                // key into a zeroed 64-byte seed.
                let mut seed = [0u8; 64];
                let n = tail.len().min(16);
                seed[..n].copy_from_slice(&tail[..n]);
                lmk_seed = Some(seed);
            }
            IvGen::Tcw => {
                let ivb = spec.iv_bytes();
                let mut iv_seed = [0u8; 16];
                iv_seed[..ivb].copy_from_slice(&tail[..ivb]);
                let mut whitening = [0u8; TCW_WHITENING_BYTES];
                whitening.copy_from_slice(&tail[ivb..ivb + TCW_WHITENING_BYTES]);
                tcw = Some(Tcw { iv_seed, whitening });
            }
            _ => {}
        }

        let benbi_shift = (sector_size as usize
            / spec.transform_block_bytes().min(sector_size as usize))
        .trailing_zeros();
        Ok(Self {
            spec,
            sector_size,
            tfms,
            lmk_seed,
            tcw,
            benbi_shift,
        })
    }

    /// The spec this engine was keyed from.
    pub fn spec(&self) -> &CipherSpec {
        &self.spec
    }

    /// Sector size in bytes.
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn tfm(&self, sector: u64) -> &Tfm {
        // `tfms` has a power-of-two length ≥ 1 (checked by `layout`).
        &self.tfms[(sector as usize) & (self.tfms.len() - 1)]
    }

    /// Build the IV for `sector`, with `benbi_shift` for the `benbi`
    /// generator. For `lmk` this is the all-zero IV decryption starts
    /// from; the real one depends on the data.
    pub(crate) fn iv(&self, sector: u64, benbi_shift: u32) -> Iv {
        let len = self.spec.iv_bytes();
        let mut iv = [0u8; 32];
        // Generators that write a 64-bit value need 8 bytes; every mode
        // with an IV has at least that.
        if len >= 8 {
            match self.spec.ivgen {
                IvGen::Null | IvGen::Lmk => {}
                IvGen::Plain => iv[..4].copy_from_slice(&(sector as u32).to_le_bytes()),
                IvGen::Plain64 => iv[..8].copy_from_slice(&sector.to_le_bytes()),
                IvGen::Plain64Be => iv[len - 8..len].copy_from_slice(&sector.to_be_bytes()),
                IvGen::Benbi => {
                    // dm-crypt numbers cipher blocks from 1 across the volume.
                    let val = sector.wrapping_shl(benbi_shift).wrapping_add(1);
                    iv[len - 8..len].copy_from_slice(&val.to_be_bytes());
                }
                IvGen::Essiv(_) => {
                    iv[..8].copy_from_slice(&sector.to_le_bytes());
                    if let Some(c) = &self.tfm(sector).essiv {
                        c.encrypt(&mut iv[..len]);
                    }
                }
                IvGen::Eboiv => {
                    let off = sector.wrapping_mul(self.sector_size as u64);
                    iv[..8].copy_from_slice(&off.to_le_bytes());
                    if let Keyed::Chain(c) = &self.tfm(sector).keyed {
                        c.encrypt(&mut iv[..len]);
                    }
                }
                IvGen::Tcw => {
                    if let Some(t) = &self.tcw {
                        let s = sector.to_le_bytes();
                        for (i, b) in iv[..len].iter_mut().enumerate() {
                            *b = t.iv_seed[i] ^ s[i % 8];
                        }
                    }
                }
            }
        }
        Iv { buf: iv, len }
    }

    /// Decrypt `buf` in place. `buf` holds whole consecutive sectors
    /// starting at `first_sector`; its length must be a multiple of
    /// [`sector_size`](Self::sector_size).
    pub fn decrypt(&self, first_sector: u64, buf: &mut [u8]) -> Result<()> {
        self.apply(first_sector, buf, false, 1, self.benbi_shift)
    }

    /// Encrypt `buf` in place. Mirrors [`decrypt`](Self::decrypt).
    pub fn encrypt(&self, first_sector: u64, buf: &mut [u8]) -> Result<()> {
        self.apply(first_sector, buf, true, 1, self.benbi_shift)
    }

    /// Decrypt `buf` in place, numbering its sectors as dm-crypt does for a
    /// LUKS payload (no `iv_large_sectors`): `first_iv_sector` counts
    /// 512-byte units (the sector at payload byte `o` is `o / 512`),
    /// consecutive sectors are `sector_size / 512` apart, and `benbi`
    /// shifts by `9 - log2(block_size)`. For sectors of 512 bytes this is
    /// the same numbering as [`decrypt`](Self::decrypt); below 512 bytes,
    /// a size dm-crypt does not have, it falls back to it.
    pub fn decrypt_iv512(&self, first_iv_sector: u64, buf: &mut [u8]) -> Result<()> {
        let (step, shift) = self.iv512_numbering();
        self.apply(first_iv_sector, buf, false, step, shift)
    }

    /// Encrypt `buf` in place. Mirrors [`decrypt_iv512`](Self::decrypt_iv512).
    pub fn encrypt_iv512(&self, first_iv_sector: u64, buf: &mut [u8]) -> Result<()> {
        let (step, shift) = self.iv512_numbering();
        self.apply(first_iv_sector, buf, true, step, shift)
    }

    /// The IV dm-crypt generates for IV sector `iv_sector` of a LUKS
    /// payload — what an authenticated volume mixes into its tag.
    pub(crate) fn iv512(&self, iv_sector: u64) -> Iv {
        let (_, shift) = self.iv512_numbering();
        self.iv(iv_sector, shift)
    }

    /// Decrypt one sector in place under an IV supplied by the caller —
    /// a `random` IV read back from integrity metadata. `sector` only
    /// selects the key of a multi-key spec.
    pub(crate) fn decrypt_with_iv(&self, sector: u64, iv: &[u8], data: &mut [u8]) {
        let mut full = [0u8; 32];
        let n = iv.len().min(32);
        full[..n].copy_from_slice(&iv[..n]);
        self.run(self.tfm(sector), &full, data, false);
    }

    /// Whether a sector gets the same IV as IV sector `sector` under
    /// [`encrypt`](Self::encrypt)'s numbering and as IV sector
    /// `iv512_sector` under [`encrypt_iv512`](Self::encrypt_iv512)'s: then
    /// both encrypt it the same way. Always true for `ecb`, which takes no
    /// IV, and for the `null` generator.
    pub(crate) fn same_iv_as_iv512(&self, sector: u64, iv512_sector: u64) -> bool {
        if self.spec.mode == Mode::Ecb {
            return true;
        }
        if matches!(self.spec.ivgen, IvGen::Lmk | IvGen::Tcw) || self.tfms.len() > 1 {
            // The sector number reaches these outside the IV too.
            return sector == iv512_sector;
        }
        let (_, shift) = self.iv512_numbering();
        self.iv(sector, self.benbi_shift) == self.iv(iv512_sector, shift)
    }

    /// The IV step between consecutive sectors and the `benbi` shift of
    /// dm-crypt's 512-byte numbering (Linux 6.18.66
    /// `drivers/md/dm-crypt.c:1593`, and `:414-434`: the shift is
    /// `9 - log2(transform block size)`).
    fn iv512_numbering(&self) -> (u64, u32) {
        if self.sector_size < 512 {
            (1, self.benbi_shift)
        } else {
            (
                self.sector_size as u64 / 512,
                9 - self.spec.transform_block_bytes().trailing_zeros(),
            )
        }
    }

    fn apply(
        &self,
        first_sector: u64,
        buf: &mut [u8],
        encrypt: bool,
        step: u64,
        benbi_shift: u32,
    ) -> Result<()> {
        let ss = self.sector_size as usize;
        if !buf.len().is_multiple_of(ss) {
            return Err(crate::Error::InvalidArgument(format!(
                "crypt: buffer of {} bytes is not a whole number of {ss}-byte sectors",
                buf.len()
            )));
        }
        for (i, sector) in buf.chunks_exact_mut(ss).enumerate() {
            let index = (i as u64)
                .checked_mul(step)
                .and_then(|o| first_sector.checked_add(o))
                .ok_or_else(|| {
                    crate::Error::InvalidArgument("crypt: sector index overflows u64".into())
                })?;
            self.apply_one(index, sector, encrypt, benbi_shift);
        }
        Ok(())
    }

    fn apply_one(&self, index: u64, sector: &mut [u8], encrypt: bool, benbi_shift: u32) {
        let tfm = self.tfm(index);
        match self.spec.ivgen {
            IvGen::Lmk => {
                if encrypt {
                    let iv = self.lmk_iv(index, sector);
                    self.run(tfm, &iv, sector, true);
                } else {
                    // Blocks after the first do not depend on the IV, so
                    // decrypt under a zero IV, derive the real one from
                    // the plaintext tail, and fix up the first block.
                    self.run(tfm, &[0u8; 16], sector, false);
                    let iv = self.lmk_iv(index, sector);
                    for (b, v) in sector.iter_mut().zip(iv) {
                        *b ^= v;
                    }
                }
            }
            IvGen::Tcw => {
                let iv = self.iv(index, benbi_shift);
                if encrypt {
                    self.run(tfm, &iv, sector, true);
                    self.tcw_whiten(index, sector);
                } else {
                    self.tcw_whiten(index, sector);
                    self.run(tfm, &iv, sector, false);
                }
            }
            _ => {
                let iv = self.iv(index, benbi_shift);
                self.run(tfm, &iv, sector, encrypt);
            }
        }
    }

    /// The loop-AES IV of a sector: MD5 without padding over
    /// `[seed] ‖ plaintext[16..] ‖ sector-number block`, the raw chaining
    /// value being the IV.
    fn lmk_iv(&self, sector: u64, plain: &[u8]) -> [u8; 16] {
        let mut state = MD5_INIT;
        if let Some(seed) = &self.lmk_seed {
            md5_compress(&mut state, seed);
        }
        let mut tail = [0u8; 16];
        tail[..4].copy_from_slice(&(sector as u32).to_le_bytes());
        let hi = (((sector >> 32) as u32) & 0x00ff_ffff) | 0x8000_0000;
        tail[4..8].copy_from_slice(&hi.to_le_bytes());
        tail[8..12].copy_from_slice(&4024u32.to_le_bytes());

        // 496 bytes of plaintext and the 16-byte tail are eight blocks.
        let body = plain.get(16..).unwrap_or(&[]);
        let mut block = [0u8; 64];
        let mut chunks = body.chunks_exact(64);
        for c in &mut chunks {
            block.copy_from_slice(c);
            md5_compress(&mut state, &block);
        }
        let rem = chunks.remainder();
        block = [0u8; 64];
        block[..rem.len()].copy_from_slice(rem);
        if rem.len() + 16 <= 64 {
            block[rem.len()..rem.len() + 16].copy_from_slice(&tail);
        }
        md5_compress(&mut state, &block);

        let mut iv = [0u8; 16];
        for (o, w) in iv.chunks_exact_mut(4).zip(state) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        iv
    }

    /// XOR the TrueCrypt whitening for `sector` over the data.
    fn tcw_whiten(&self, sector: u64, data: &mut [u8]) {
        let Some(t) = &self.tcw else { return };
        let s = sector.to_le_bytes();
        let mut buf = [0u8; 16];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = t.whitening[i] ^ s[i % 8];
        }
        // CRC-32 (seed 0, no final inversion) of each 32-bit quarter.
        for q in buf.chunks_exact_mut(4) {
            let mut crc = 0u32;
            for &byte in q.iter() {
                crc ^= byte as u32;
                for _ in 0..8 {
                    crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
                }
            }
            q.copy_from_slice(&crc.to_le_bytes());
        }
        let mut w = [0u8; 8];
        for i in 0..4 {
            w[i] = buf[i] ^ buf[12 + i];
            w[4 + i] = buf[4 + i] ^ buf[8 + i];
        }
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= w[i % 8];
        }
    }

    /// Run the mode over one sector.
    fn run(&self, tfm: &Tfm, iv: &[u8], data: &mut [u8], encrypt: bool) {
        /// Bytes handed to the cipher in one batch.
        const BATCH: usize = 256;
        let bs = self.spec.algo.block_bytes();
        match (&tfm.keyed, self.spec.mode) {
            (Keyed::Xts { data: dc, tweak }, _) => {
                // dm-crypt hands the generated IV to XTS as its tweak
                // block, so the generator matters here as much as under
                // CBC.
                let mut t = [0u8; 16];
                t.copy_from_slice(&iv[..16]);
                tweak.encrypt(&mut t);
                let mut t = u128::from_le_bytes(t);
                let mut tweaks = [0u8; BATCH];
                for chunk in data.chunks_mut(BATCH) {
                    let n = chunk.len();
                    for tw in tweaks[..n].chunks_exact_mut(16) {
                        tw.copy_from_slice(&t.to_le_bytes());
                        t = (t << 1) ^ if t >> 127 != 0 { 0x87 } else { 0 };
                    }
                    for (b, tw) in chunk.iter_mut().zip(&tweaks) {
                        *b ^= tw;
                    }
                    if encrypt {
                        dc.encrypt(chunk);
                    } else {
                        dc.decrypt(chunk);
                    }
                    for (b, tw) in chunk.iter_mut().zip(&tweaks) {
                        *b ^= tw;
                    }
                }
            }
            (Keyed::Lrw { block, key2, inc }, _) => {
                let mut ivb = [0u8; 16];
                ivb.copy_from_slice(&iv[..16]);
                let mut index = u128::from_be_bytes(ivb);
                let mut t = gf128_mul(*key2, index);
                let mut tweaks = [0u8; BATCH];
                for chunk in data.chunks_mut(BATCH) {
                    let n = chunk.len();
                    for tw in tweaks[..n].chunks_exact_mut(16) {
                        tw.copy_from_slice(&t.to_be_bytes());
                        t ^= inc[(index.trailing_ones() as usize).min(127)];
                        index = index.wrapping_add(1);
                    }
                    for (b, tw) in chunk.iter_mut().zip(&tweaks) {
                        *b ^= tw;
                    }
                    if encrypt {
                        block.encrypt(chunk);
                    } else {
                        block.decrypt(chunk);
                    }
                    for (b, tw) in chunk.iter_mut().zip(&tweaks) {
                        *b ^= tw;
                    }
                }
            }
            (Keyed::Adiantum(a), _) => {
                let mut tweak = [0u8; 32];
                let n = iv.len().min(32);
                tweak[..n].copy_from_slice(&iv[..n]);
                if encrypt {
                    a.encrypt(&tweak, data);
                } else {
                    a.decrypt(&tweak, data);
                }
            }
            (Keyed::Chain(c), Mode::Ecb) => {
                if encrypt {
                    c.encrypt(data);
                } else {
                    c.decrypt(data);
                }
            }
            (Keyed::Chain(c), Mode::Ctr) => {
                // The whole IV block is one big-endian counter.
                let mut counter = [0u8; 16];
                counter[..bs].copy_from_slice(&iv[..bs]);
                let mut ks = [0u8; BATCH];
                for chunk in data.chunks_mut(BATCH) {
                    let n = chunk.len().div_ceil(bs) * bs;
                    for k in ks[..n].chunks_exact_mut(bs) {
                        k.copy_from_slice(&counter[..bs]);
                        for b in counter[..bs].iter_mut().rev() {
                            *b = b.wrapping_add(1);
                            if *b != 0 {
                                break;
                            }
                        }
                    }
                    c.encrypt(&mut ks[..n]);
                    for (b, k) in chunk.iter_mut().zip(&ks) {
                        *b ^= k;
                    }
                }
            }
            (Keyed::Chain(c), Mode::Pcbc) => {
                let mut chain = [0u8; 16];
                chain[..bs].copy_from_slice(&iv[..bs]);
                let mut before = [0u8; 16];
                for block in data.chunks_exact_mut(bs) {
                    before[..bs].copy_from_slice(block);
                    if encrypt {
                        for (b, v) in block.iter_mut().zip(&chain) {
                            *b ^= v;
                        }
                        c.encrypt(block);
                    } else {
                        c.decrypt(block);
                        for (b, v) in block.iter_mut().zip(&chain) {
                            *b ^= v;
                        }
                    }
                    // Next chain value: plaintext ⊕ ciphertext.
                    for ((v, a), b) in chain.iter_mut().zip(&before).zip(block.iter()) {
                        *v = a ^ b;
                    }
                }
            }
            (Keyed::Chain(c), _) => {
                let mut chain = [0u8; 16];
                chain[..bs].copy_from_slice(&iv[..bs]);
                if encrypt {
                    for block in data.chunks_exact_mut(bs) {
                        for (b, v) in block.iter_mut().zip(&chain) {
                            *b ^= v;
                        }
                        c.encrypt(block);
                        chain[..bs].copy_from_slice(block);
                    }
                } else {
                    // Decrypt a batch at a time so the cipher can run its
                    // blocks in parallel, then undo the chaining.
                    let mut ct = [0u8; BATCH];
                    for chunk in data.chunks_mut(BATCH) {
                        let n = chunk.len() / bs * bs;
                        ct[..n].copy_from_slice(&chunk[..n]);
                        c.decrypt(&mut chunk[..n]);
                        for (i, b) in chunk[..n].iter_mut().enumerate() {
                            *b ^= if i < bs { chain[i] } else { ct[i - bs] };
                        }
                        if n >= bs {
                            chain[..bs].copy_from_slice(&ct[n - bs..n]);
                        }
                    }
                }
            }
        }
    }
}

const MD5_INIT: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

const MD5_S: [[u32; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

/// The MD5 compression function (RFC 1321) on one 64-byte block. `lmk`
/// needs the bare chaining value, which no finished digest exposes.
fn md5_compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    for (w, c) in m.iter_mut().zip(block.chunks_exact(4)) {
        *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    let [mut a, mut b, mut c, mut d] = *state;
    for i in 0..64 {
        let (f, g) = match i / 16 {
            0 => ((b & c) | (!b & d), i),
            1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let f = f.wrapping_add(a).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
        a = d;
        d = c;
        c = b;
        b = b.wrapping_add(f.rotate_left(MD5_S[i / 16][i % 4]));
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_common_specs() {
        let s = CipherSpec::parse("aes-xts-plain64", 64).unwrap();
        assert_eq!(s.algo, Algo::Aes);
        assert_eq!(s.mode, Mode::Xts);
        assert_eq!(s.ivgen, IvGen::Plain64);
        assert_eq!(s.to_spec_string(), "aes-xts-plain64");

        let s = CipherSpec::parse("aes-cbc-essiv:sha256", 32).unwrap();
        assert_eq!(s.mode, Mode::Cbc);
        assert_eq!(s.ivgen, IvGen::Essiv(HashAlgorithm::Sha256));
        assert_eq!(s.to_spec_string(), "aes-cbc-essiv:sha256");

        let s = CipherSpec::parse("aes-ecb", 32).unwrap();
        assert_eq!(s.mode, Mode::Ecb);
        assert_eq!(s.to_spec_string(), "aes-ecb");
    }

    #[test]
    fn rejects_ciphers_that_are_not_implemented() {
        let err = CipherSpec::parse("anubis-xts-plain64", 64).unwrap_err();
        assert!(matches!(err, crate::Error::Unsupported(_)), "{err}");
        let err = CipherSpec::parse("aes-hctr2-plain64", 32).unwrap_err();
        assert!(matches!(err, crate::Error::Unsupported(_)), "{err}");
        // A 64-bit block cipher cannot carry a 128-bit tweak.
        assert!(CipherSpec::parse("blowfish-xts-plain64", 32).is_err());
        assert!(CipherSpec::parse("aes-adiantum-plain64", 32).is_err());
    }

    #[test]
    fn parses_multi_key_and_capi_specs() {
        let s = CipherSpec::parse("aes:64-cbc-lmk", 64 * 16).unwrap();
        assert_eq!((s.key_count, s.ivgen), (64, IvGen::Lmk));
        assert_eq!(s.to_spec_string(), "aes:64-cbc-lmk");
        // loop-AES v3: a 65th key seeds the IV.
        assert!(CipherSpec::parse("aes:64-cbc-lmk", 65 * 16).is_ok());
        assert!(CipherSpec::parse("aes:3-cbc-lmk", 48).is_err());

        let s = CipherSpec::parse("capi:xts(aes)-plain64", 64).unwrap();
        assert_eq!(s.to_spec_string(), "aes-xts-plain64");
        let s = CipherSpec::parse("capi:adiantum(xchacha12,aes)-plain64", 32).unwrap();
        assert_eq!(s.to_spec_string(), "xchacha12,aes-adiantum-plain64");
    }

    /// The table `md5_compress` adds in is `floor(2³² · |sin(i + 1)|)`,
    /// and a hand-padded message must hash to what a real MD5 gives.
    #[test]
    fn md5_compress_is_md5() {
        for (i, k) in MD5_K.iter().enumerate() {
            let want = (4294967296.0 * ((i + 1) as f64).sin().abs()).floor() as u32;
            assert_eq!(*k, want, "K[{i}]");
        }
        let msg = b"The quick brown fox jumps over the lazy dog";
        let mut block = [0u8; 64];
        block[..msg.len()].copy_from_slice(msg);
        block[msg.len()] = 0x80;
        block[56..].copy_from_slice(&(msg.len() as u64 * 8).to_le_bytes());
        let mut state = MD5_INIT;
        md5_compress(&mut state, &block);
        let got: Vec<u8> = state.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(got, HashAlgorithm::Md5.digest(msg).as_slice());
    }

    #[test]
    fn rejects_mismatched_key_lengths() {
        // XTS halves the key, so 32 total is AES-128 per half — fine.
        assert!(CipherSpec::parse("aes-xts-plain64", 32).is_ok());
        // 48 total halves to 24 (AES-192) — legal for AES.
        assert!(CipherSpec::parse("aes-xts-plain64", 48).is_ok());
        // 40 halves to 20, which is no AES key length.
        assert!(CipherSpec::parse("aes-xts-plain64", 40).is_err());
        // Odd totals cannot be halved at all.
        assert!(CipherSpec::parse("aes-xts-plain64", 33).is_err());
        // SM4 is 128-bit only.
        assert!(CipherSpec::parse("sm4-cbc-plain64", 32).is_err());
        assert!(CipherSpec::parse("sm4-cbc-plain64", 16).is_ok());
    }

    /// Every mode must round-trip a multi-sector buffer.
    #[test]
    fn round_trips_every_mode() {
        for (spec_str, key_len) in [
            ("aes-xts-plain64", 64),
            ("aes-xts-plain64", 32),
            ("aes-cbc-essiv:sha256", 32),
            ("aes-cbc-plain64", 16),
            ("aes-cbc-plain", 32),
            ("aes-cbc-plain64be", 32),
            ("aes-cbc-benbi", 32),
            ("aes-ctr-plain64", 32),
            ("aes-ecb", 32),
            ("camellia-xts-plain64", 64),
            ("aria-cbc-plain64", 32),
            ("sm4-cbc-plain64", 16),
            ("serpent-xts-plain64", 64),
            ("twofish-cbc-essiv:sha256", 32),
            ("cast6-xts-plain64", 40),
            ("cast5-cbc-plain64", 16),
            ("cast5-cbc-essiv:md5", 5),
            ("blowfish-cbc-benbi", 56),
            ("blowfish-ctr-plain64", 4),
            ("des3_ede-cbc-plain64be", 24),
            ("des3_ede-ecb", 24),
            ("des-pcbc-plain", 8),
            ("aes-pcbc-plain64", 24),
            ("aes-lrw-benbi", 48),
            ("serpent-lrw-plain64", 32),
            ("xchacha12,aes-adiantum-plain64", 32),
            ("xchacha20,aes-adiantum-plain64", 32),
            ("aes-cbc-lmk", 32),
            ("aes:4-cbc-lmk", 64),
            ("aes:64-cbc-lmk", 65 * 16),
            ("aes-cbc-tcw", 64),
            ("blowfish-cbc-tcw", 56),
            ("aes-cbc-eboiv", 16),
            ("aes:2-xts-plain64", 64),
        ] {
            let spec = CipherSpec::parse(spec_str, key_len).unwrap();
            let key: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(7)).collect();
            let c = SectorCipher::new(spec, &key, 512).unwrap();

            let plain: Vec<u8> = (0..512 * 3).map(|i| (i % 251) as u8).collect();
            let mut buf = plain.clone();
            c.encrypt(9, &mut buf).unwrap();
            assert_ne!(buf, plain, "{spec_str} left the plaintext alone");
            c.decrypt(9, &mut buf).unwrap();
            assert_eq!(buf, plain, "{spec_str} failed to round-trip");
        }
    }

    /// The sector index must actually reach the cipher: the same plaintext
    /// at two sector indices has to encrypt differently. (ECB is the
    /// deliberate exception — it has no IV at all.)
    #[test]
    fn sector_index_diversifies_ciphertext() {
        for (spec_str, key_len) in [
            ("aes-xts-plain64", 64),
            ("aes-cbc-essiv:sha256", 32),
            ("aes-cbc-plain64", 32),
            ("aes-cbc-plain", 32),
            ("aes-cbc-plain64be", 32),
            ("aes-cbc-benbi", 32),
            ("aes-ctr-plain64", 32),
        ] {
            let spec = CipherSpec::parse(spec_str, key_len).unwrap();
            let key = vec![0x5au8; key_len];
            let c = SectorCipher::new(spec, &key, 512).unwrap();
            let mut a = vec![0u8; 512];
            let mut b = vec![0u8; 512];
            c.encrypt(0, &mut a).unwrap();
            c.encrypt(1, &mut b).unwrap();
            assert_ne!(a, b, "{spec_str} ignored the sector index");
        }
    }

    /// A wrong key must not decrypt to the original plaintext.
    #[test]
    fn wrong_key_does_not_recover_plaintext() {
        let spec = CipherSpec::parse("aes-xts-plain64", 64).unwrap();
        let plain = vec![0xa5u8; 512];
        let mut buf = plain.clone();
        SectorCipher::new(spec.clone(), &[1u8; 64], 512)
            .unwrap()
            .encrypt(0, &mut buf)
            .unwrap();
        SectorCipher::new(spec, &[2u8; 64], 512)
            .unwrap()
            .decrypt(0, &mut buf)
            .unwrap();
        assert_ne!(buf, plain);
    }

    #[test]
    fn rejects_partial_sector_buffers() {
        let spec = CipherSpec::parse("aes-xts-plain64", 64).unwrap();
        let c = SectorCipher::new(spec, &[0u8; 64], 512).unwrap();
        let mut buf = vec![0u8; 500];
        assert!(matches!(
            c.encrypt(0, &mut buf),
            Err(crate::Error::InvalidArgument(_))
        ));
    }

    /// The IV generator drives the XTS tweak, as it does in dm-crypt. It
    /// used to be ignored, so every XTS spec but `plain64` (and `plain`
    /// below 2^32 sectors) decrypted a real volume to garbage.
    #[test]
    fn xts_honours_the_iv_generator() {
        let key: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(13).wrapping_add(5))
            .collect();
        let enc = |spec: &str, sector: u64| {
            let c = SectorCipher::new(CipherSpec::parse(spec, 64).unwrap(), &key, 512).unwrap();
            let mut buf = vec![0u8; 512];
            c.encrypt(sector, &mut buf).unwrap();
            buf
        };
        // A bare `aes-xts` is plain64, and plain64 is the bare sector index
        // — the same bytes purecrypto produces from the index directly.
        assert_eq!(enc("aes-xts", 7), enc("aes-xts-plain64", 7));
        let direct = {
            use purecrypto::cipher::{Aes256, Xts};
            let d: &[u8; 32] = key[..32].try_into().unwrap();
            let t: &[u8; 32] = key[32..].try_into().unwrap();
            let x = Xts::new(Aes256::new(d), Aes256::new(t));
            let mut buf = vec![0u8; 512];
            x.encrypt_sector(7, &mut buf).unwrap();
            buf
        };
        assert_eq!(enc("aes-xts-plain64", 7), direct);

        // `plain` is the 32-bit generator: equal below 2^32, wrapping above.
        assert_eq!(enc("aes-xts-plain", 7), enc("aes-xts-plain64", 7));
        assert_eq!(enc("aes-xts-plain", 1 << 32), enc("aes-xts-plain64", 0));
        assert_ne!(enc("aes-xts-plain64", 1 << 32), enc("aes-xts-plain64", 0));

        // The other generators place (or transform) the counter differently.
        for spec in [
            "aes-xts-plain64be",
            "aes-xts-benbi",
            "aes-xts-essiv:sha256",
            "aes-xts-null",
        ] {
            assert_ne!(enc(spec, 1), enc("aes-xts-plain64", 1), "{spec} was inert");
        }
        // `null` is one tweak for the whole volume.
        assert_eq!(enc("aes-xts-null", 1), enc("aes-xts-null", 99));
        // `plain64be` at sector 1 sets the IV's last byte, i.e. tweak 1 << 120.
        let direct_be = {
            use purecrypto::cipher::{Aes256, Xts};
            let d: &[u8; 32] = key[..32].try_into().unwrap();
            let t: &[u8; 32] = key[32..].try_into().unwrap();
            let x = Xts::new(Aes256::new(d), Aes256::new(t));
            let mut buf = vec![0u8; 512];
            x.encrypt_sector(1u128 << 120, &mut buf).unwrap();
            buf
        };
        assert_eq!(enc("aes-xts-plain64be", 1), direct_be);
    }

    /// dm-crypt's `benbi` IV is `(iv_sector << (9 - log2(16))) + 1`
    /// big-endian in the last 8 bytes, with the IV sector in 512-byte units
    /// for every encryption sector size. The 512-byte numbering must not
    /// scale the counter a second time; the public numbering keeps its own
    /// shift.
    #[test]
    fn benbi_counts_cipher_blocks_from_512_byte_iv_sectors() {
        for ss in [512u32, 4096] {
            let spec = CipherSpec::parse("aes-cbc-benbi", 32).unwrap();
            let c = SectorCipher::new(spec, &[3u8; 32], ss).unwrap();
            let (_, shift) = c.iv512_numbering();
            let iv = c.iv(8, shift);
            assert_eq!(iv[..8], [0u8; 8], "sector size {ss}");
            assert_eq!(iv[8..], ((8u64 << 5) + 1).to_be_bytes(), "sector size {ss}");
        }
        let spec = CipherSpec::parse("aes-cbc-benbi", 32).unwrap();
        let c = SectorCipher::new(spec, &[3u8; 32], 4096).unwrap();
        assert_eq!(c.iv(1, c.benbi_shift)[8..], ((1u64 << 8) + 1).to_be_bytes());
    }

    /// Under the 512-byte numbering, several sectors in one call step
    /// their IV sectors by `sector_size / 512`, as dm-crypt numbers them;
    /// the public `encrypt` keeps stepping by one sector.
    #[test]
    fn multi_sector_calls_step_iv_sectors_in_512_byte_units() {
        let spec = CipherSpec::parse("aes-xts-plain64", 64).unwrap();
        let c = SectorCipher::new(spec, &[9u8; 64], 4096).unwrap();
        let mut both = vec![0u8; 8192];
        c.encrypt_iv512(8, &mut both).unwrap();
        let mut second = vec![0u8; 4096];
        c.encrypt_iv512(16, &mut second).unwrap();
        assert_eq!(both[4096..], second[..]);

        let mut both = vec![0u8; 8192];
        c.encrypt(1, &mut both).unwrap();
        let mut second = vec![0u8; 4096];
        c.encrypt(2, &mut second).unwrap();
        assert_eq!(both[4096..], second[..]);
    }

    /// Below 512 bytes the 512-byte numbering falls back to the public one
    /// (whole sectors, `benbi` shift `log2(sector_size / 16)`), so both
    /// decrypt what fstool 0.5.4 wrote at those sizes: this is
    /// ciphertext 0.5.4 wrote with `aes-cbc-benbi`, key bytes 0..32, two
    /// sectors from sector 1, plaintext byte `i` = `i * 7 + 1`.
    #[test]
    fn benbi_below_512_bytes_still_decrypts_0_5_4_ciphertext() {
        const CT: [(u32, &str); 3] = [
            (
                16,
                "0fb84caea39771df8e1f6466f658a8786c8fb28a63fdc9af6475e0ca375884fb",
            ),
            (
                32,
                "3245f8767fdbf98d50aa3c1ced39b5187507cb0d1205d9327fc74e67364ff713\
                 6b6dcc8eaf6fb4b3822412c53a16b82ccfc967cfb35ec03211c4155d2dc5bf11",
            ),
            (
                256,
                "3becec3ab0ecaa2ba8723e5d59cf0659f778576e1e656f8437df66a9278e1d5e\
                 2f063c5c3d8ff1ca9839e4e9a29e4e653506f637a6a8cc8d8829c1e8eb814249\
                 a96e22a09a92b8ee0ff90e4fd1c439a7da5360a3ad300fb96bf95f8eaafd787e\
                 123d36cdcf38bf892c48fd83f1c995601adde6878ec667541316c6a162afeb7a\
                 463399f17a5ca10c0b93778d331dd0717a4784f8a203f910d26a2c1a550dd33a\
                 54550c240d3ba2a0a11c13dcab1c3c0db85b6d59f51351c53d91b8d49c86d91b\
                 3204b2cd829cb3d440752119efd4de2bd8d793a8d8a8433f9b347075b52e4695\
                 f71dcffb32ef66acac466f09450baa42f3780c3dc388725f17315933bc4bc5c8\
                 32bda3fac744cd85ddafd88f8d6aaaedb1276fc78c21930da31f195792c5b539\
                 19d1f2f6a94cfcfce2bbcf603d952e92da240f1a64f1e185c6f0d455a0562657\
                 9adf17491783916d900117dbb66520242815ba739cc75bd9471cbee528dd35d8\
                 d2e66ff16ab1d9ea04203b5b0c2dd0a4b49e5d27010aa1ad5794e37e2a5b237c\
                 56659fe5eb36c1a8281f6d1057a26fb897f9fe356745f3dd8d7b532255a8b355\
                 9d86daf8908af0c4e3bc8486a1f9e0bb7fa541ac0e6a7ddf0d9fe8e9cbee3fe9\
                 a00aa0adcc11abfad6f4c98ca3b3269bd4fc7e96873bb1d5f53324c97c47e922\
                 d087dcf54257d66aaf91c3e103ff442b18fda1061bfce492a20eeabf215367c0",
            ),
        ];
        let key: Vec<u8> = (0u8..32).collect();
        for (ss, hex) in CT {
            let mut buf: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            assert_eq!(buf.len(), 2 * ss as usize);
            let spec = CipherSpec::parse("aes-cbc-benbi", 32).unwrap();
            let c = SectorCipher::new(spec, &key, ss).unwrap();
            let mut buf512 = buf.clone();
            c.decrypt(1, &mut buf).unwrap();
            c.decrypt_iv512(1, &mut buf512).unwrap();
            let want: Vec<u8> = (0..2 * ss as usize).map(|i| (i * 7 + 1) as u8).collect();
            assert_eq!(buf, want, "sector size {ss}");
            assert_eq!(buf512, want, "sector size {ss}, 512-byte numbering");
        }
    }

    /// IEEE 1619-2007 XTS-AES-128 vector 1 (all-zero key, tweak 0), via the
    /// `aes-xts-plain64` spec — pins our sector-index → tweak wiring to the
    /// published vector, not just to our own round-trip.
    #[test]
    fn matches_ieee1619_xts_vector() {
        let spec = CipherSpec::parse("aes-xts-plain64", 32).unwrap();
        let c = SectorCipher::new(spec, &[0u8; 32], 32).unwrap();
        let mut buf = [0u8; 32];
        c.encrypt(0, &mut buf).unwrap();
        // 917cf69ebd68b2ec9b9fe9a3eadda692 cd43d2f59598ed858c02c2652fbf922e
        let expect = [
            0x91, 0x7c, 0xf6, 0x9e, 0xbd, 0x68, 0xb2, 0xec, 0x9b, 0x9f, 0xe9, 0xa3, 0xea, 0xdd,
            0xa6, 0x92, 0xcd, 0x43, 0xd2, 0xf5, 0x95, 0x98, 0xed, 0x85, 0x8c, 0x02, 0xc2, 0x65,
            0x2f, 0xbf, 0x92, 0x2e,
        ];
        assert_eq!(buf, expect);
    }
}
