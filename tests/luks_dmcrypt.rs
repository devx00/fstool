//! The LUKS sector-cipher engine against the Linux kernel's dm-crypt.
//!
//! `tests/luks_dmcrypt_vectors.bin` holds one record per cipher
//! specification: a deterministic plaintext written through a real
//! dm-crypt mapping (Linux 6.8.0-100-generic aarch64, `dmsetup` 1.02.205
//! from Debian trixie, in a privileged container) and the ciphertext read
//! back from the backing file. Generator: for each `(spec, key_bytes,
//! sector_size, sectors)`
//!
//! ```text
//! losetup -f --show v.img
//! dmsetup create v --table "0 <n> crypt <spec> <keyhex> <iv_offset> <loop> 0 [1 sector_size:<ss>]"
//! (write plaintext to /dev/mapper/v, fsync) ; dmsetup remove v
//! ```
//!
//! with `iv_offset` = 4294967299 (past 2³², so `plain` and `plain64`
//! differ; rounded to the sector size for sectors above 512 bytes),
//! key byte `i` = `73·i + 29·n + 11` for record `n`, plaintext byte `i` =
//! `(i · 2654435761) >> 13`. Record layout, little-endian: `u16` spec
//! length, spec, `u16` key length, key, `u32` sector size, `u64` IV
//! sector, `u32` sector count, ciphertext.
//!
//! It covers every cipher (aes, serpent, twofish, camellia, cast6, sm4,
//! aria, cast5, blowfish, des3_ede, des) at every key length the kernel
//! takes for it, in xts, cbc, ctr, ecb, lrw, pcbc and adiantum, under the
//! plain, plain64, plain64be, benbi, null, essiv, lmk, tcw and eboiv IV
//! generators, plus multi-key (`aes:64-cbc-lmk`) mappings and 1024/4096
//! byte sectors.

#![cfg(feature = "luks")]

use fstool::block::luks::crypt::{CipherSpec, SectorCipher};

const VECTORS: &[u8] = include_bytes!("luks_dmcrypt_vectors.bin");

fn plaintext(n: usize) -> Vec<u8> {
    (0..n as u64)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect()
}

struct Record<'a> {
    spec: &'a str,
    key: &'a [u8],
    sector_size: u32,
    iv_sector: u64,
    cipher: &'a [u8],
}

fn records() -> Vec<Record<'static>> {
    fn take<'a>(v: &mut &'a [u8], n: usize) -> &'a [u8] {
        let (a, b) = v.split_at(n);
        *v = b;
        a
    }
    let mut out = Vec::new();
    let mut v = VECTORS;
    while !v.is_empty() {
        let len = u16::from_le_bytes(take(&mut v, 2).try_into().unwrap()) as usize;
        let spec = std::str::from_utf8(take(&mut v, len)).unwrap();
        let klen = u16::from_le_bytes(take(&mut v, 2).try_into().unwrap()) as usize;
        let key = take(&mut v, klen);
        let sector_size = u32::from_le_bytes(take(&mut v, 4).try_into().unwrap());
        let iv_sector = u64::from_le_bytes(take(&mut v, 8).try_into().unwrap());
        let sectors = u32::from_le_bytes(take(&mut v, 4).try_into().unwrap());
        let cipher = take(&mut v, sector_size as usize * sectors as usize);
        out.push(Record {
            spec,
            key,
            sector_size,
            iv_sector,
            cipher,
        });
    }
    out
}

#[test]
fn decrypts_what_dm_crypt_wrote() {
    let records = records();
    assert_eq!(records.len(), 233);
    let mut bad = Vec::new();
    for r in &records {
        let what = format!(
            "{} ({}-byte key, {}-byte sectors)",
            r.spec,
            r.key.len(),
            r.sector_size
        );
        let spec = CipherSpec::parse(r.spec, r.key.len()).unwrap_or_else(|e| panic!("{what}: {e}"));
        let c =
            SectorCipher::new(spec, r.key, r.sector_size).unwrap_or_else(|e| panic!("{what}: {e}"));
        let plain = plaintext(r.cipher.len());
        let mut buf = r.cipher.to_vec();
        c.decrypt_iv512(r.iv_sector, &mut buf).unwrap();
        if buf != plain {
            bad.push(format!("decrypt {what}"));
        }
        let mut buf = plain.clone();
        c.encrypt_iv512(r.iv_sector, &mut buf).unwrap();
        if buf != r.cipher {
            bad.push(format!("encrypt {what}"));
        }
    }
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// Every family the task names appears in the vector file.
#[test]
fn vectors_cover_every_cipher_and_mode() {
    let specs: Vec<&str> = records().iter().map(|r| r.spec).collect();
    for cipher in [
        "aes", "serpent", "twofish", "camellia", "cast5", "cast6", "blowfish", "des3_ede", "sm4",
        "aria",
    ] {
        for tail in [
            "-cbc-plain64",
            "-cbc-plain",
            "-cbc-plain64be",
            "-cbc-benbi",
            "-cbc-null",
            "-cbc-tcw",
            "-ctr-plain64",
            "-ecb",
        ] {
            let want = format!("{cipher}{tail}");
            assert!(specs.contains(&want.as_str()), "{want}");
        }
        assert!(
            specs
                .iter()
                .any(|s| s.starts_with(&format!("{cipher}-pcbc-"))),
            "{cipher} pcbc"
        );
        if !matches!(cipher, "cast5" | "blowfish" | "des3_ede") {
            for tail in ["-xts-plain64", "-xts-plain", "-cbc-lmk", "-lrw-benbi"] {
                let want = format!("{cipher}{tail}");
                assert!(specs.contains(&want.as_str()), "{want}");
            }
        }
        if cipher != "des3_ede" {
            assert!(
                specs
                    .iter()
                    .any(|s| s.starts_with(&format!("{cipher}-cbc-essiv:"))),
                "{cipher} essiv"
            );
        }
    }
    assert!(specs.contains(&"xchacha12,aes-adiantum-plain64"));
    assert!(specs.contains(&"xchacha20,aes-adiantum-plain64"));
}
