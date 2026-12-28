//! `fstool::block::luks` against volumes made by the reference
//! implementation.
//!
//! ## Where the fixtures come from
//!
//! Every `tests/luks_*.sparse` is a volume formatted by **cryptsetup
//! 2.7.5** (Debian trixie `cryptsetup-bin`, OpenSSL 3.5 backend) in a
//! privileged container on **Linux 6.8.0-100-generic** (aarch64), whose
//! payload was written through the kernel's own dm-crypt / dm-integrity
//! mapping (`cryptsetup open`, write to `/dev/mapper/…`, `cryptsetup
//! close`) or, for the re-encryption states, converted by `cryptsetup
//! reencrypt` in userspace. Nothing is hand-built. Every `luksFormat` ran
//! on a loop device with the lowest costs the tool takes
//! (`--pbkdf-force-iterations 1000`; Argon2 `--pbkdf-force-iterations 4
//! --pbkdf-memory 32|64`) and the passphrase `pw0`:
//!
//! ```text
//! LUKS1   luksFormat --type luks1 -q -c CIPHER -s BITS -h HASH --pbkdf-force-iterations 1000 --align-payload 8
//!   l1_slots              aes-cbc-essiv:sha256 128 sha256, then seven × luksAddKey (pw1…pw7;
//!                         slot 5 from a key file: --new-keyfile-offset 3 --new-keyfile-size 40)
//!   l1_serpent_xts_plain  serpent-xts-plain 256 sha1      l1_twofish_cbc_essiv  twofish-cbc-essiv:sha256 128 sha512
//!   l1_camellia_cbc_plain camellia-cbc-plain 128 ripemd160 l1_cast5_cbc_plain64 cast5-cbc-plain64 128 whirlpool
//!   l1_blowfish_cbc_benbi blowfish-cbc-benbi 64 sha256    l1_des3_cbc_null      des3_ede-cbc-null 192 sha256
//!   l1_aria_ecb           aria-ecb 128 sha256             l1_aes_cbc_lmk        aes-cbc-lmk 128 sha256
//!   l1_blowfish_cbc_tcw   blowfish-cbc-tcw 224 sha256     l1_aes_lrw_benbi      aes-lrw-benbi 256 sha256
//!   l1_aes_pcbc_plain64   aes-pcbc-plain64 128 sha256
//!   l1_detached           aes-xts-plain64 256 sha256, --header l1_detached.hdr
//! LUKS2   luksFormat --type luks2 -q -c CIPHER -s BITS PBKDF --sector-size SS
//!                    --luks2-metadata-size 16k --luks2-keyslots-size N --offset M
//!   l2_aes_xts_argon2id_4k aes-xts-plain64 256 argon2id 4096   l2_cast6_cbc_plain64be cast6-cbc-plain64be 128 pbkdf2/sha512 2048
//!   l2_sm4_ctr_argon2i     sm4-ctr-plain64 128 argon2i 1024    l2_adiantum_4k         xchacha12,aes-adiantum-plain64 256 pbkdf2 4096
//!   l2_multi    blowfish-cbc-plain64 64 pbkdf2 --label fixture --subsystem fstool; luksAddKey pw1 (argon2i),
//!               luksAddKey pw2 (argon2id, --keyslot-cipher camellia-xts-plain64 --keyslot-key-size 256),
//!               luksAddKey --unbound -s 64 (pw3); config --key-slot 1 --priority prefer;
//!               config --key-slot 2 --priority ignore; token import
//!   l2_detached aes-xts-plain64 256 argon2id 512, --header l2_detached.hdr
//!   l2_integ_*  luksFormat … --integrity I --integrity-no-wipe, then only the byte ranges
//!               [0,16384) [65536,73728) [size-4096,size) written:
//!                 gcm     aes-gcm-random   aead        128  ss 512
//!                 chacha  chacha20-random  poly1305    256  ss 512
//!                 hmac    aes-xts-plain64  hmac-sha256 256  ss 512   (512-bit volume key)
//!                 ccm     aes-ccm-random   aead        152  ss 1024
//!                 aegis   aegis128-random  aead        128  ss 2048
//!                 ivonly  aes-xts-random   none        256  ss 512
//!               gcm_live (ss 4096): as gcm, then reopened, sectors 1, 2 and 17 overwritten with
//!               `dd oflag=direct conv=fsync`, and the backing file copied while still mapped —
//!               the new sectors exist only in the dm-integrity journal.
//!   l2_reenc_init   aes-cbc-essiv:sha256 128, then
//!                   reencrypt --force-offline-reencrypt --init-only -c camellia-cbc-essiv:sha256 -s 128
//!   l2_reenc_mid    aes-cbc-essiv:sha256 128, then reencrypt --force-offline-reencrypt
//!                   -c twofish-cbc-essiv:sha256 -s 128 --hotzone-size 16k --resilience checksum,
//!                   stopped with SIGINT part-way
//!   l2_encrypt_init a plaintext image, then reencrypt --encrypt --type luks2 --force-offline-reencrypt
//!                   -c aes-cbc-essiv:sha256 -s 128 --reduce-device-size 256k --init-only
//!   l2_encrypt_mid  the same, then reencrypt --resume-only, stopped with SIGINT part-way
//!   l2_decrypt_init aes-cbc-essiv:sha256 128, then reencrypt --decrypt --force-offline-reencrypt
//!                   --header l2_decrypt_init.hdr --init-only
//! ```
//!
//! Plaintext byte `i` is `((i + base) · 2654435761) >> 11` (`base` 0, or
//! 7777 for the sectors rewritten in `gcm_live`); the two in-place
//! encryption images use the same bytes with every 512-byte block whose
//! index is not a multiple of 16 zeroed.
//!
//! ## How they are stored
//!
//! Raw images are megabytes of zeros around a few hundred KiB, so each is
//! stored with its all-zero 512-byte blocks elided: `"LKSZ"`, `u64`
//! length, then `(u64 offset, u32 length, bytes)` runs. Two things were
//! zeroed before packing, both unreachable through the header and both
//! random filler: the AF areas of *disabled* LUKS1 keyslots, and in
//! `l1_slots` / `l2_multi` the AF material of the keyslots listed in the
//! tests below (so that a volume with eight filled slots stays under
//! 256 KiB). A passphrase for such a slot is then expected to fail.

#![cfg(feature = "luks")]

use std::io::{Read, Seek, SeekFrom};

use fstool::Error;
use fstool::block::luks::{self, LuksBackend, LuksReader, OpenOptions, Version, v2};
use fstool::block::{BlockDevice, MemoryBackend};

fn unpack(packed: &[u8]) -> Vec<u8> {
    assert_eq!(&packed[..4], b"LKSZ");
    let len = u64::from_le_bytes(packed[4..12].try_into().unwrap()) as usize;
    let mut out = vec![0u8; len];
    let mut at = 12;
    while at < packed.len() {
        let off = u64::from_le_bytes(packed[at..at + 8].try_into().unwrap()) as usize;
        let n = u32::from_le_bytes(packed[at + 8..at + 12].try_into().unwrap()) as usize;
        out[off..off + n].copy_from_slice(&packed[at + 12..at + 12 + n]);
        at += 12 + n;
    }
    out
}

macro_rules! fixture {
    ($name:literal) => {
        unpack(include_bytes!(concat!("luks_", $name, ".sparse")))
    };
}

fn dense_from(n: usize, base: u64) -> Vec<u8> {
    (0..n as u64)
        .map(|i| ((i + base).wrapping_mul(2654435761) >> 11) as u8)
        .collect()
}

fn dense(n: usize) -> Vec<u8> {
    dense_from(n, 0)
}

fn sparse(n: usize) -> Vec<u8> {
    let mut d = dense(n);
    for (b, block) in d.chunks_mut(512).enumerate() {
        if b % 16 != 0 {
            block.fill(0);
        }
    }
    d
}

fn open(image: &[u8], opts: OpenOptions) -> fstool::Result<LuksReader> {
    luks::open_with(MemoryBackend::from_bytes(image.to_vec()), opts)
}

fn pw(p: &str) -> OpenOptions {
    OpenOptions::new().passphrase(p)
}

fn read_all(r: &mut LuksReader) -> Vec<u8> {
    let mut out = vec![0u8; r.total_size() as usize];
    r.read_at(0, &mut out).unwrap();
    out
}

fn cipher_of(r: &LuksReader) -> String {
    r.segments_info()[0].cipher.clone().unwrap()
}

/// Read the whole payload and compare it with the plaintext, then again
/// through ragged, sector-straddling reads and the `Read`/`Seek` cursor.
fn check_payload(r: &mut LuksReader, want: &[u8], what: &str) {
    assert_eq!(r.total_size(), want.len() as u64, "{what}: size");
    assert!(read_all(r) == want, "{what}: whole payload differs");
    for (off, len) in [
        (1usize, 1usize),
        (511, 2),
        (4095, 4099),
        (700, 5000),
        (3, 9000),
    ] {
        if off + len > want.len() {
            continue;
        }
        let mut buf = vec![0u8; len];
        r.read_at(off as u64, &mut buf).unwrap();
        assert!(buf == want[off..off + len], "{what}: read {off}+{len}");
    }
    r.seek(SeekFrom::Start(want.len() as u64 - 100)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, want[want.len() - 100..], "{what}: cursor read");
    let mut one = [0u8; 1];
    assert!(matches!(
        r.read_at(want.len() as u64, &mut one),
        Err(Error::OutOfBounds { .. })
    ));
    assert!(matches!(r.write_at(0, &one), Err(Error::Immutable { .. })));
}

// ------------------------------------------------------------------ LUKS1

/// One volume per cipher family, chaining mode, IV generator and PBKDF2/AF
/// hash: everything decrypts to what dm-crypt was given.
#[test]
fn luks1_cipher_and_hash_matrix() {
    let cases: [(&str, Vec<u8>, &str, &str); 11] = [
        (
            "serpent-xts-plain",
            fixture!("l1_serpent_xts_plain.img"),
            "sha1",
            "serpent",
        ),
        (
            "twofish-cbc-essiv:sha256",
            fixture!("l1_twofish_cbc_essiv.img"),
            "sha512",
            "twofish",
        ),
        (
            "camellia-cbc-plain",
            fixture!("l1_camellia_cbc_plain.img"),
            "ripemd160",
            "camellia",
        ),
        (
            "cast5-cbc-plain64",
            fixture!("l1_cast5_cbc_plain64.img"),
            "whirlpool",
            "cast5",
        ),
        (
            "blowfish-cbc-benbi",
            fixture!("l1_blowfish_cbc_benbi.img"),
            "sha256",
            "blowfish",
        ),
        (
            "des3_ede-cbc-null",
            fixture!("l1_des3_cbc_null.img"),
            "sha256",
            "des3_ede",
        ),
        ("aria-ecb", fixture!("l1_aria_ecb.img"), "sha256", "aria"),
        (
            "aes-cbc-lmk",
            fixture!("l1_aes_cbc_lmk.img"),
            "sha256",
            "aes",
        ),
        (
            "blowfish-cbc-tcw",
            fixture!("l1_blowfish_cbc_tcw.img"),
            "sha256",
            "blowfish",
        ),
        (
            "aes-lrw-benbi",
            fixture!("l1_aes_lrw_benbi.img"),
            "sha256",
            "aes",
        ),
        (
            "aes-pcbc-plain64",
            fixture!("l1_aes_pcbc_plain64.img"),
            "sha256",
            "aes",
        ),
    ];
    let want = dense(12288);
    for (cipher, image, hash, name) in &cases {
        assert_eq!(luks::detect(image), Some(Version::V1), "{cipher}");
        let mut r = open(image, pw("pw0")).unwrap_or_else(|e| panic!("{cipher}: {e}"));
        let luks::Header::V1(h) = r.header() else {
            panic!("{cipher}: not LUKS1")
        };
        assert_eq!(h.hash_spec, *hash, "{cipher}");
        assert_eq!(h.cipher_name, *name, "{cipher}");
        assert_eq!(cipher_of(&r), *cipher);
        check_payload(&mut r, &want, cipher);

        // A wrong passphrase is refused, not turned into garbage.
        assert!(
            matches!(open(image, pw("pw1")), Err(Error::InvalidArgument(_))),
            "{cipher}"
        );

        // The read-write opener shares the engine.
        let mut b = LuksBackend::open_read_only(MemoryBackend::from_bytes(image.clone()), "pw0")
            .unwrap_or_else(|e| panic!("{cipher}: {e}"));
        let mut got = vec![0u8; want.len()];
        b.read_at(0, &mut got).unwrap();
        assert!(got == want, "{cipher}: LuksBackend");
    }
}

/// All eight LUKS1 keyslots are in use. The fixture keeps the AF material
/// of slots 0, 5 and 7; the other five were zeroed to keep it small.
#[test]
fn luks1_every_keyslot_and_the_key_file() {
    let image = fixture!("l1_slots.img");
    let want = dense(12288);
    let luks::Header::V1(h) = open(&image, pw("pw0")).unwrap().header().clone() else {
        panic!("not LUKS1")
    };
    assert!(h.slots.iter().all(|s| s.is_enabled()));

    for p in ["pw0", "pw7"] {
        let mut r = open(&image, pw(p)).unwrap();
        check_payload(&mut r, &want, p);
    }
    // Slot 5 holds bytes 3..43 of the key file.
    let key_file = include_bytes!("luks_l1_slots.key");
    let mut r = open(
        &image,
        OpenOptions::new()
            .key_file_bytes(key_file, 3, Some(40))
            .unwrap(),
    )
    .unwrap();
    check_payload(&mut r, &want, "key file");
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/luks_l1_slots.key");
    let mut r = open(
        &image,
        OpenOptions::new().key_file(path, 3, Some(40)).unwrap(),
    )
    .unwrap();
    check_payload(&mut r, &want, "key file by path");
    // The whole file, or another window of it, is a different passphrase.
    for (off, size) in [(0, None), (3, Some(41)), (4, Some(40))] {
        let o = OpenOptions::new()
            .key_file_bytes(key_file, off, size)
            .unwrap();
        assert!(matches!(open(&image, o), Err(Error::InvalidArgument(_))));
    }
    // More than the file holds cannot be asked for.
    assert!(
        OpenOptions::new()
            .key_file_bytes(key_file, 90, Some(40))
            .is_err()
    );
    assert!(OpenOptions::new().key_file(path, 90, Some(40)).is_err());

    // Slots whose material was zeroed, and a passphrase no slot has.
    for p in ["pw1", "pw2", "pw3", "pw4", "pw6", "nope"] {
        assert!(
            matches!(open(&image, pw(p)), Err(Error::InvalidArgument(_))),
            "{p}"
        );
    }
    // Restricting the search to one slot.
    assert!(open(&image, pw("pw7").keyslot(7)).is_ok());
    assert!(open(&image, pw("pw7").keyslot(0)).is_err());
    // Several credentials: the first that fits wins.
    assert!(open(&image, pw("nope").passphrase("pw7")).is_ok());

    // The raw volume key.
    let r = open(&image, pw("pw0")).unwrap();
    let key = r.volume_keys()[0].as_bytes().to_vec();
    assert_eq!(key.len(), 16);
    let mut r = open(&image, OpenOptions::new().volume_key(&key)).unwrap();
    check_payload(&mut r, &want, "volume key");
    let mut wrong = key.clone();
    wrong[0] ^= 1;
    assert!(open(&image, OpenOptions::new().volume_key(&wrong)).is_err());
    assert!(open(&image, OpenOptions::new()).is_err());
}

#[test]
fn luks1_detached_header() {
    let header = fixture!("l1_detached.hdr");
    let data = fixture!("l1_detached.img");
    let want = dense(12288);
    let hdr = || Box::new(MemoryBackend::from_bytes(header.clone())) as Box<dyn BlockDevice>;

    let mut r = open(&data, pw("pw0").header_device(hdr())).unwrap();
    assert_eq!(cipher_of(&r), "aes-xts-plain64");
    check_payload(&mut r, &want, "detached");
    assert!(open(&data, pw("bad").header_device(hdr())).is_err());

    // The data device alone carries no header; the header alone has no
    // payload and says so.
    assert!(matches!(
        open(&data, pw("pw0")),
        Err(Error::InvalidImage(_))
    ));
    assert!(matches!(
        open(&header, pw("pw0")),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        LuksBackend::open(MemoryBackend::from_bytes(header.clone()), "pw0"),
        Err(Error::Unsupported(_))
    ));
}

// ------------------------------------------------------------------ LUKS2

/// PBKDF2, Argon2i and Argon2id keyslots; 1024-, 2048- and 4096-byte
/// sectors; the remaining cipher families and Adiantum.
#[test]
fn luks2_cipher_kdf_and_sector_size_matrix() {
    let cases: [(&str, Vec<u8>, u32, &str); 4] = [
        (
            "aes-xts-plain64",
            fixture!("l2_aes_xts_argon2id_4k.img"),
            4096,
            "argon2id",
        ),
        (
            "cast6-cbc-plain64be",
            fixture!("l2_cast6_cbc_plain64be.img"),
            2048,
            "pbkdf2",
        ),
        (
            "sm4-ctr-plain64",
            fixture!("l2_sm4_ctr_argon2i.img"),
            1024,
            "argon2i",
        ),
        (
            "xchacha12,aes-adiantum-plain64",
            fixture!("l2_adiantum_4k.img"),
            4096,
            "pbkdf2",
        ),
    ];
    let want = dense(16384);
    for (cipher, image, sector, kdf) in &cases {
        assert_eq!(luks::detect(image), Some(Version::V2), "{cipher}");
        let mut r = open(image, pw("pw0")).unwrap_or_else(|e| panic!("{cipher}: {e}"));
        let luks::Header::V2 { meta, .. } = r.header() else {
            panic!("{cipher}: not LUKS2")
        };
        let got_kdf = match &meta.keyslots["0"].kdf {
            v2::Kdf::Pbkdf2 { .. } => "pbkdf2",
            v2::Kdf::Argon2i { .. } => "argon2i",
            v2::Kdf::Argon2id { .. } => "argon2id",
        };
        assert_eq!(got_kdf, *kdf, "{cipher}");
        assert_eq!(cipher_of(&r), *cipher);
        assert_eq!(r.segments_info()[0].sector_size, *sector);
        assert_eq!(r.block_size(), *sector);
        check_payload(&mut r, &want, cipher);
        assert!(matches!(
            open(image, pw("pw1")),
            Err(Error::InvalidArgument(_))
        ));

        let key = r.volume_keys()[0].as_bytes().to_vec();
        let mut r = open(image, OpenOptions::new().volume_key(&key)).unwrap();
        check_payload(&mut r, &want, cipher);

        let mut b = LuksBackend::open_read_only(MemoryBackend::from_bytes(image.clone()), "pw0")
            .unwrap_or_else(|e| panic!("{cipher}: {e}"));
        let mut got = vec![0u8; want.len()];
        b.read_at(0, &mut got).unwrap();
        assert!(got == want, "{cipher}: LuksBackend");
    }
}

/// Three passphrase slots with three KDFs and three priorities, a slot
/// with its own area cipher, an unbound key and a token.
#[test]
fn luks2_keyslots_priorities_unbound_keys_and_tokens() {
    let image = fixture!("l2_multi.img");
    let want = dense(12288);
    let r = open(&image, pw("pw0")).unwrap();
    let luks::Header::V2 { bin, meta } = r.header().clone() else {
        panic!("not LUKS2")
    };
    assert_eq!(bin.label, "fixture");
    assert_eq!(bin.subsystem, "fstool");
    assert_eq!(meta.keyslots.len(), 4);
    assert_eq!(meta.keyslots["1"].priority, Some(2));
    assert_eq!(meta.keyslots["2"].priority, Some(0));
    assert_eq!(meta.keyslots["2"].area.encryption, "camellia-xts-plain64");
    assert_eq!(meta.tokens.len(), 1);
    // The unbound key's digest covers no segment.
    assert!(meta.digests.values().any(|d| d.segments.is_empty()));

    for p in ["pw0", "pw1", "pw2"] {
        let mut r = open(&image, pw(p)).unwrap_or_else(|e| panic!("{p}: {e}"));
        assert_eq!(cipher_of(&r), "blowfish-cbc-plain64");
        check_payload(&mut r, &want, p);
    }
    // The unbound key opens nothing (and its material was zeroed).
    assert!(matches!(
        open(&image, pw("pw3")),
        Err(Error::InvalidArgument(_))
    ));
    // Slot selection.
    assert!(open(&image, pw("pw1").keyslot(1)).is_ok());
    assert!(open(&image, pw("pw1").keyslot(0)).is_err());
    // An Argon2 slot over the memory limit is refused, not allocated.
    assert!(matches!(
        open(&image, pw("pw1").max_kdf_memory_kib(16)),
        Err(Error::Unsupported(_))
    ));
    assert!(open(&image, pw("pw0").max_kdf_memory_kib(16)).is_ok());
    // So are KDF costs over the caller's limits.
    assert!(matches!(
        open(&image, pw("pw0").max_kdf_iterations(999)),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        open(&image, pw("pw0").max_kdf_time_cost(3)),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn luks2_detached_header() {
    let header = fixture!("l2_detached.hdr");
    let data = fixture!("l2_detached.img");
    let want = dense(16384);
    let hdr = || Box::new(MemoryBackend::from_bytes(header.clone())) as Box<dyn BlockDevice>;
    let mut r = open(&data, pw("pw0").header_device(hdr())).unwrap();
    assert_eq!(r.segments_info()[0].sector_size, 512);
    check_payload(&mut r, &want, "detached");
    assert!(open(&data, pw("bad").header_device(hdr())).is_err());
    assert!(open(&data, pw("pw0")).is_err());
}

/// The secondary header copy takes over when the primary is destroyed.
#[test]
fn luks2_opens_from_the_spare_header() {
    let mut image = fixture!("l2_cast6_cbc_plain64be.img");
    image[..4096].fill(0);
    let mut r = open(&image, pw("pw0")).unwrap();
    check_payload(&mut r, &dense(16384), "spare");
}

// -------------------------------------------------------------- integrity

/// The ranges the integrity fixtures had written through dm-crypt.
fn written(size: usize) -> [(usize, usize); 3] {
    [(0, 16384), (65536, 73728), (size - 4096, size)]
}

/// Authenticated volumes: written sectors verify and decrypt, sectors
/// that were never written (all-zero tags) are an error, and so is any
/// tampering.
#[test]
fn luks2_integrity_volumes_verify_every_sector() {
    /// Name, image, plaintext size, cipher, integrity type, sector size.
    type Case = (
        &'static str,
        Vec<u8>,
        usize,
        &'static str,
        &'static str,
        u32,
    );
    let cases: [Case; 5] = [
        (
            "gcm",
            fixture!("l2_integ_gcm.img"),
            1130496,
            "aes-gcm-random",
            "aead",
            512,
        ),
        (
            "chacha",
            fixture!("l2_integ_chacha.img"),
            81920,
            "chacha20-random",
            "poly1305",
            512,
        ),
        (
            "hmac",
            fixture!("l2_integ_hmac.img"),
            999424,
            "aes-xts-plain64",
            "hmac(sha256)",
            512,
        ),
        (
            "ccm",
            fixture!("l2_integ_ccm.img"),
            565248,
            "aes-ccm-random",
            "aead",
            1024,
        ),
        (
            "aegis",
            fixture!("l2_integ_aegis.img"),
            663552,
            "aegis128-random",
            "aead",
            2048,
        ),
    ];
    for (name, image, size, cipher, integrity, sector) in &cases {
        let mut r = open(image, pw("pw0")).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(r.total_size(), *size as u64, "{name}");
        let info = r.segments_info()[0].clone();
        assert_eq!(info.cipher.as_deref(), Some(*cipher), "{name}");
        assert_eq!(info.integrity.as_deref(), Some(*integrity), "{name}");
        assert_eq!(info.sector_size, *sector, "{name}");
        assert_eq!(r.journaled_blocks(), 0, "{name}");

        let want = dense(*size);
        for (a, b) in written(*size) {
            let mut buf = vec![0u8; b - a];
            r.read_at(a as u64, &mut buf)
                .unwrap_or_else(|e| panic!("{name} {a}: {e}"));
            assert!(buf == want[a..b], "{name}: range {a}..{b}");
        }
        // Unaligned, sector-straddling.
        let mut buf = vec![0u8; 5000];
        r.read_at(777, &mut buf).unwrap();
        assert!(buf == want[777..5777], "{name}: ragged read");

        // Never written: the tag is all zeros and cannot verify.
        let mut buf = vec![0u8; *sector as usize];
        let err = r.read_at(32768, &mut buf).unwrap_err();
        assert!(matches!(err, Error::InvalidImage(_)), "{name}: {err}");
        // … and a read that runs from good sectors into a bad one fails.
        let mut buf = vec![0u8; 16384 + *sector as usize];
        assert!(r.read_at(0, &mut buf).is_err(), "{name}");

        assert!(matches!(
            open(image, pw("bad")),
            Err(Error::InvalidArgument(_))
        ));

        // Flip one bit anywhere in the data device behind the header:
        // what is read back is either an error or exactly the plaintext
        // (the bit was outside what these sectors depend on) — never
        // silently different data.
        let luks::Header::V2 { meta, .. } = r.header() else {
            panic!()
        };
        let start = meta.segments["0"].offset as usize;
        let nonzero: Vec<usize> = (start..image.len()).filter(|&i| image[i] != 0).collect();
        let mut failures = 0;
        for k in 0..120 {
            let at = nonzero[(k * 7919 + 13) % nonzero.len()];
            let mut bad = image.clone();
            bad[at] ^= 1 << (k % 8);
            let Ok(mut r) = open(&bad, pw("pw0")) else {
                failures += 1;
                continue;
            };
            for (a, b) in written(*size) {
                if b > r.total_size() as usize {
                    failures += 1;
                    continue;
                }
                let mut buf = vec![0u8; b - a];
                match r.read_at(a as u64, &mut buf) {
                    Ok(()) => assert!(buf == want[a..b], "{name}: flip at {at} went unnoticed"),
                    Err(_) => failures += 1,
                }
            }
        }
        assert!(failures > 0, "{name}: no flip was ever detected");
    }
}

/// `aes-xts-random` with integrity `none`: dm-integrity stores only the
/// random per-sector IV. Nothing is authenticated.
#[test]
fn luks2_stored_iv_without_authentication() {
    let image = fixture!("l2_integ_ivonly.img");
    let size = 454656;
    let mut r = open(&image, pw("pw0")).unwrap();
    assert_eq!(r.total_size(), size as u64);
    assert_eq!(r.segments_info()[0].integrity.as_deref(), Some("none"));
    let want = dense(size);
    for (a, b) in written(size) {
        let mut buf = vec![0u8; b - a];
        r.read_at(a as u64, &mut buf).unwrap();
        assert!(buf == want[a..b], "range {a}..{b}");
    }
    // Unwritten sectors read as whatever zeros decrypt to.
    let mut buf = vec![0u8; 512];
    r.read_at(32768, &mut buf).unwrap();
}

/// An image of a mapped device: three sectors were rewritten and
/// committed to the dm-integrity journal but not yet written back.
#[test]
fn luks2_integrity_journal_is_replayed() {
    let image = fixture!("l2_integ_gcm_live.img");
    let size = 794624;
    let ss = 4096;
    let mut r = open(&image, pw("pw0")).unwrap();
    assert_eq!(r.total_size(), size as u64);
    assert_eq!(r.segments_info()[0].sector_size, ss as u32);
    // One commit, three entries.
    assert_eq!(r.journaled_blocks(), 3);

    let old = dense(size);
    let new = dense_from(size, 7777);
    let mut want = old.clone();
    for s in [1usize, 2, 17] {
        want[s * ss..(s + 1) * ss].copy_from_slice(&new[s * ss..(s + 1) * ss]);
    }
    for (a, b) in written(size) {
        let mut buf = vec![0u8; b - a];
        r.read_at(a as u64, &mut buf).unwrap();
        assert!(buf == want[a..b], "range {a}..{b}");
    }
    // Without the journal those sectors would still hold the old data:
    // the replay is what makes the difference.
    assert_ne!(old[ss..2 * ss], want[ss..2 * ss]);
}

// ---------------------------------------------------------- re-encryption

fn segment_ciphers(r: &LuksReader) -> Vec<Option<String>> {
    r.segments_info().iter().map(|s| s.cipher.clone()).collect()
}

/// Re-encryption initialised but nothing converted yet: two volume keys
/// in the header, the payload still entirely under the old one.
#[test]
fn luks2_reencryption_initialised() {
    let image = fixture!("l2_reenc_init.img");
    let mut r = open(&image, pw("pw0")).unwrap();
    assert_eq!(
        segment_ciphers(&r),
        [Some("aes-cbc-essiv:sha256".to_owned())]
    );
    check_payload(&mut r, &dense(12288), "reenc init");
    // The read-write opener stays away from it.
    assert!(matches!(
        LuksBackend::open(MemoryBackend::from_bytes(image.clone()), "pw0"),
        Err(Error::Unsupported(_))
    ));
}

/// Re-encryption stopped part-way: the front of the device is under the
/// new cipher and key, the rest under the old, and the second segment
/// numbers its IVs from its `iv_tweak`.
#[test]
fn luks2_reencryption_in_progress_reads_both_segments() {
    let image = fixture!("l2_reenc_mid.img");
    let want = dense(98304);
    let mut r = open(&image, pw("pw0")).unwrap();
    assert_eq!(
        segment_ciphers(&r),
        [
            Some("twofish-cbc-essiv:sha256".to_owned()),
            Some("aes-cbc-essiv:sha256".to_owned())
        ]
    );
    let info = r.segments_info().to_vec();
    assert!(info[0].len > 0 && info[1].len > 0);
    assert_eq!(info[1].start, info[0].len);
    check_payload(&mut r, &want, "reenc mid");
    // A read across the boundary.
    let b = info[0].len as usize;
    let mut buf = vec![0u8; 3000];
    r.read_at(b as u64 - 1500, &mut buf).unwrap();
    assert!(buf == want[b - 1500..b + 1500]);

    // Two volume keys; both are needed.
    let keys: Vec<Vec<u8>> = r
        .volume_keys()
        .iter()
        .map(|k| k.as_bytes().to_vec())
        .collect();
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0], keys[1]);
    let both = OpenOptions::new().volume_key(&keys[0]).volume_key(&keys[1]);
    check_payload(&mut open(&image, both).unwrap(), &want, "two volume keys");
    assert!(matches!(
        open(&image, OpenOptions::new().volume_key(&keys[0])),
        Err(Error::InvalidArgument(_))
    ));
    assert!(open(&image, pw("bad")).is_err());
}

/// Rewrite both LUKS2 header copies of `image` with `edit` applied to the
/// JSON text.
fn rewrite_json(image: &mut [u8], edit: impl Fn(&str) -> String) {
    let primary = v2::BinHeader::decode(&image[..v2::BIN_HDR_BYTES]).unwrap();
    let size = primary.hdr_size as usize;
    for off in [0, size] {
        let bin = v2::BinHeader::decode(&image[off..off + v2::BIN_HDR_BYTES]).unwrap();
        let json = edit(v2::json_text(&image[off..off + size]).unwrap());
        let sealed = v2::seal(&bin, &json).unwrap();
        image[off..off + size].copy_from_slice(&sealed);
    }
}

/// A hot zone caught mid-write needs cryptsetup's recovery; refuse it
/// rather than return a mix of old- and new-key sectors. (cryptsetup
/// marks the state with the `in-reencryption` segment flag; the flag is
/// added here to the header of the interrupted volume.)
#[test]
fn luks2_interrupted_hot_zone_is_refused() {
    let mut image = fixture!("l2_reenc_mid.img");
    let marker = "\"encryption\":\"aes-cbc-essiv:sha256\",\"sector_size\":512}";
    rewrite_json(&mut image, |json| {
        assert!(json.contains(marker), "{json}");
        json.replacen(
            marker,
            "\"encryption\":\"aes-cbc-essiv:sha256\",\"sector_size\":512,\
             \"flags\":[\"in-reencryption\"]}",
            1,
        )
    });
    let err = open(&image, pw("pw0")).unwrap_err();
    assert!(
        matches!(&err, Error::Unsupported(m) if m.contains("hot zone")),
        "{err}"
    );

    // Requirements this reader does not know are refused by name.
    let mut image = fixture!("l2_reenc_mid.img");
    rewrite_json(&mut image, |json| {
        json.replace("online-reencrypt-v2", "some-new-thing")
    });
    let err = open(&image, pw("pw0")).unwrap_err();
    assert!(
        matches!(&err, Error::Unsupported(m) if m.contains("some-new-thing")),
        "{err}"
    );
}

/// In-place encryption, initialised: all plaintext, with the head of the
/// data moved to the tail of the device.
#[test]
fn luks2_inplace_encryption_initialised() {
    let image = fixture!("l2_encrypt_init.img");
    let mut r = open(&image, pw("pw0")).unwrap();
    assert_eq!(segment_ciphers(&r), [None, None]);
    check_payload(&mut r, &sparse(262144), "encrypt init");
    // Plaintext or not, the passphrase has to be the volume's.
    assert!(matches!(
        open(&image, pw("bad")),
        Err(Error::InvalidArgument(_))
    ));
}

/// In-place encryption stopped part-way: a plaintext segment and an
/// encrypted one.
#[test]
fn luks2_inplace_encryption_in_progress() {
    let image = fixture!("l2_encrypt_mid.img");
    let mut r = open(&image, pw("pw0")).unwrap();
    assert_eq!(
        segment_ciphers(&r),
        [None, Some("aes-cbc-essiv:sha256".to_owned())]
    );
    check_payload(&mut r, &sparse(262144), "encrypt mid");
    assert!(open(&image, pw("bad")).is_err());
}

/// Decryption initialised with the header moved to a file: the first
/// stretch of ciphertext now sits where the header was.
#[test]
fn luks2_decryption_initialised_with_detached_header() {
    let header = fixture!("l2_decrypt_init.hdr");
    let data = fixture!("l2_decrypt_init.img");
    let hdr = Box::new(MemoryBackend::from_bytes(header)) as Box<dyn BlockDevice>;
    let mut r = open(&data, pw("pw0").header_device(hdr)).unwrap();
    assert_eq!(r.segments_info().len(), 2);
    check_payload(&mut r, &dense(147456), "decrypt init");
}

// ------------------------------------------------------------- robustness

/// Open and read a little; any outcome but a panic or a hang is fine.
fn poke(image: Vec<u8>, header: Option<Vec<u8>>) {
    let mut opts = pw("pw0")
        .max_kdf_memory_kib(1024)
        .max_kdf_iterations(20_000)
        .max_kdf_time_cost(16);
    if let Some(h) = header {
        opts = opts.header_device(Box::new(MemoryBackend::from_bytes(h)));
    }
    if let Ok(mut r) = luks::open_with(MemoryBackend::from_bytes(image), opts) {
        let n = r.total_size().min(9000) as usize;
        let mut buf = vec![0u8; n];
        let _ = r.read_at(0, &mut buf);
        let tail = r.total_size().saturating_sub(600);
        let mut buf = vec![0u8; (r.total_size() - tail) as usize];
        let _ = r.read_at(tail, &mut buf);
    }
}

#[test]
fn truncated_images_never_panic() {
    let images = [
        fixture!("l1_blowfish_cbc_benbi.img"),
        fixture!("l2_cast6_cbc_plain64be.img"),
        fixture!("l2_integ_gcm_live.img"),
        fixture!("l2_reenc_mid.img"),
        fixture!("l2_encrypt_mid.img"),
    ];
    for image in &images {
        let n = image.len();
        let mut cuts: Vec<usize> = vec![0, 1, 7, 8, 100, 511, 512, 591, 592, 4095, 4096, 4097];
        cuts.extend((1..40).map(|i| n * i / 40));
        cuts.extend([
            16384,
            16385,
            20480,
            32768,
            32769,
            40000,
            98304,
            110592,
            n - 1,
        ]);
        for cut in cuts {
            if cut < n {
                poke(image[..cut].to_vec(), None);
            }
        }
    }
    // A truncated detached header, and a truncated data device under a
    // good one.
    let header = fixture!("l2_decrypt_init.hdr");
    let data = fixture!("l2_decrypt_init.img");
    for i in 0..24 {
        poke(data.clone(), Some(header[..header.len() * i / 24].to_vec()));
        poke(data[..data.len() * i / 24].to_vec(), Some(header.clone()));
    }
}

#[test]
fn corrupted_binary_headers_never_panic() {
    // LUKS1: every byte of the 592-byte phdr.
    let image = fixture!("l1_blowfish_cbc_benbi.img");
    for at in 0..592 {
        for bit in [0x01u8, 0x80, 0xff] {
            let mut bad = image.clone();
            bad[at] ^= bit;
            poke(bad, None);
        }
    }
    // LUKS2: the binary header of the primary copy with the secondary
    // gone, so the damaged copy is the only one.
    let image = fixture!("l2_cast6_cbc_plain64be.img");
    for at in (0..512).step_by(3) {
        let mut bad = image.clone();
        bad[at] ^= 0x55;
        bad[16384..20480].fill(0);
        poke(bad, None);
    }
}

/// Mutate the LUKS2 JSON — re-sealed, so the checksum passes and the
/// parser and everything behind it sees the damage.
#[test]
fn corrupted_luks2_metadata_never_panics() {
    for image in [
        fixture!("l2_cast6_cbc_plain64be.img"),
        fixture!("l2_integ_gcm_live.img"),
        fixture!("l2_reenc_mid.img"),
        fixture!("l2_encrypt_mid.img"),
    ] {
        let primary = v2::BinHeader::decode(&image[..v2::BIN_HDR_BYTES]).unwrap();
        let json = v2::json_text(&image[..primary.hdr_size as usize])
            .unwrap()
            .to_owned();
        // Digits are where the offsets, sizes and counts are: push each
        // one to an extreme, and separately knock out structural bytes.
        for (at, c) in json.bytes().enumerate() {
            let replacements: &[u8] = match c {
                b'0'..=b'9' => b"09",
                b'"' | b':' | b',' | b'{' | b'}' | b'[' | b']' if at % 5 == 0 => b" ",
                b'a'..=b'z' if at % 11 == 0 => b"x",
                _ => continue,
            };
            for &rep in replacements {
                if rep == c {
                    continue;
                }
                let mut bad = image.clone();
                rewrite_json(&mut bad, |j| {
                    let mut b = j.as_bytes().to_vec();
                    b[at] = rep;
                    String::from_utf8(b).unwrap()
                });
                poke(bad, None);
            }
        }
        // Whole numbers blown up to the limits.
        for (from, to) in [
            ("\"stripes\":4000", "\"stripes\":4294967295"),
            ("\"sector_size\":512", "\"sector_size\":0"),
            ("\"sector_size\":4096", "\"sector_size\":1073741824"),
            ("\"size\":\"dynamic\"", "\"size\":\"18446744073709551615\""),
            (
                "\"iv_tweak\":\"0\"",
                "\"iv_tweak\":\"18446744073709551615\"",
            ),
            ("\"iterations\":1000", "\"iterations\":0"),
            ("\"key_size\":16", "\"key_size\":0"),
            ("\"key_size\":16", "\"key_size\":1048576"),
        ] {
            if !json.contains(from) {
                continue;
            }
            let mut bad = image.clone();
            rewrite_json(&mut bad, |j| j.replace(from, to));
            poke(bad, None);
            for field in ["offset", "size"] {
                let mut bad = image.clone();
                rewrite_json(&mut bad, |j| {
                    let key = format!("\"{field}\":\"");
                    j.replace(&key, &format!("{key}99999999999"))
                });
                poke(bad, None);
            }
        }
    }
}

/// Damage to the dm-integrity superblock and journal.
#[test]
fn corrupted_integrity_metadata_never_panics() {
    let image = fixture!("l2_integ_gcm_live.img");
    let r = open(&image, pw("pw0")).unwrap();
    let luks::Header::V2 { meta, .. } = r.header() else {
        panic!()
    };
    let start = meta.segments["0"].offset as usize;
    assert_eq!(&image[start..start + 8], b"integrt\0");
    // Every superblock byte, several ways.
    for at in start..start + 64 {
        for bit in [0x01u8, 0x10, 0x80, 0xff] {
            let mut bad = image.clone();
            bad[at] ^= bit;
            poke(bad, None);
        }
    }
    // The journal: entry sectors and the commit ids at the end of each
    // sector.
    let journal = start + 4096;
    for at in (journal..journal + 4096).step_by(7) {
        let mut bad = image.clone();
        bad[at] ^= 0xa5;
        poke(bad, None);
    }
    for sector in 0..64 {
        let mut bad = image.clone();
        bad[journal + sector * 512 + 504 + sector % 8] ^= 1 << (sector % 8);
        poke(bad, None);
    }
    // Journal entries pointed at wild sectors.
    for value in [u64::MAX, u64::MAX - 1, 1 << 62, 193, 0xffff_fffe_0000_0000] {
        let mut bad = image.clone();
        bad[journal..journal + 8].copy_from_slice(&value.to_le_bytes());
        poke(bad, None);
    }
}
