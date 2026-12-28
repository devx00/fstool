//! Block-based OTA (`transfer.list` + `new.dat` + `patch.dat`) reader tests
//! against packages written by AOSP `blockimgdiff.py`.
//!
//! Fixtures (exact commands: `tests/android_block_ota_mkfixtures.sh`; inputs:
//! `tests/android_block_ota_inputs.py`; driver: `android_block_ota_gen.py`):
//!
//! - `full_v{1..4}.transfer.list`, `full_v{1..4}.new.dat.br`,
//!   `full_v4.new.dat.lzma`: full OTAs of an ext4 image by xpirt/img2sdat
//!   19b4f1c2 (its bundled AOSP blockimgdiff), every list version; the new
//!   data compressed by AOSP `brotli` and by `xz --format=lzma`.
//!   xpirt/sdat2img 0eec6c26 reproduces the image from each.
//! - `inc_v{1,2}.*`: incrementals between two ext4 images by the same
//!   bundled (Android 7-era) blockimgdiff.
//! - `inc_v{3,4}.*`: the same incrementals by `releasetools/blockimgdiff.py`
//!   with `bin/bsdiff` and `bin/imgdiff` from otatools.zip of
//!   ci.android.com build 17174557 (aosp-android-latest-release,
//!   aosp_cf_x86_64_only_phone-userdebug). The images hold a relocated file
//!   (`move`), edited text (`bsdiff`), edited zip archives (`imgdiff` with
//!   DEFLATE chunks), two files trading places (`stash`/`free`), and added
//!   and removed files (`new`, `zero`, `erase`).
//! - `old.img.zst`, `new.img.zst`: source and expected target, zstd.
//!
//! `compute_hash_tree` needs a verity-enabled target-files package to be
//! emitted; it is covered by a list written in the test whose expected tree
//! and root hash come from `avbtool add_hashtree_footer` (the payload
//! fixture `android_payload_verity_new.img.zst`). The stash source forms
//! are also exercised by lists written in the test.
#![cfg(all(
    feature = "android-block-ota",
    feature = "zstd",
    feature = "brotli",
    feature = "lzma",
    feature = "bzip2"
))]

use fstool::Error;
use fstool::block::android_block_ota::{
    self, BLOCK_SIZE, BlockOta, Command, NewDataCompression, Options, PatchKind,
};
use fstool::block::{BlockDevice, MemoryBackend};
use fstool::compression::{self, Algo};
use purecrypto::hash::{Digest, Sha1};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};

const FULL_LISTS: [&[u8]; 4] = [
    include_bytes!("android_block_ota_full_v1.transfer.list"),
    include_bytes!("android_block_ota_full_v2.transfer.list"),
    include_bytes!("android_block_ota_full_v3.transfer.list"),
    include_bytes!("android_block_ota_full_v4.transfer.list"),
];
const FULL_BR: [&[u8]; 4] = [
    include_bytes!("android_block_ota_full_v1.new.dat.br"),
    include_bytes!("android_block_ota_full_v2.new.dat.br"),
    include_bytes!("android_block_ota_full_v3.new.dat.br"),
    include_bytes!("android_block_ota_full_v4.new.dat.br"),
];
const FULL_LZMA: &[u8] = include_bytes!("android_block_ota_full_v4.new.dat.lzma");
const INC_LISTS: [&[u8]; 4] = [
    include_bytes!("android_block_ota_inc_v1.transfer.list"),
    include_bytes!("android_block_ota_inc_v2.transfer.list"),
    include_bytes!("android_block_ota_inc_v3.transfer.list"),
    include_bytes!("android_block_ota_inc_v4.transfer.list"),
];
const INC_NEW: [&[u8]; 4] = [
    include_bytes!("android_block_ota_inc_v1.new.dat.br"),
    include_bytes!("android_block_ota_inc_v2.new.dat.br"),
    include_bytes!("android_block_ota_inc_v3.new.dat.br"),
    include_bytes!("android_block_ota_inc_v4.new.dat.br"),
];
const INC_PATCH: [&[u8]; 4] = [
    include_bytes!("android_block_ota_inc_v1.patch.dat"),
    include_bytes!("android_block_ota_inc_v2.patch.dat"),
    include_bytes!("android_block_ota_inc_v3.patch.dat"),
    include_bytes!("android_block_ota_inc_v4.patch.dat"),
];
const OLD_ZST: &[u8] = include_bytes!("android_block_ota_old.img.zst");
const NEW_ZST: &[u8] = include_bytes!("android_block_ota_new.img.zst");
const VERITY_ZST: &[u8] = include_bytes!("android_payload_verity_new.img.zst");

const BS: usize = BLOCK_SIZE as usize;

fn unzstd(data: &[u8]) -> Vec<u8> {
    compression::decompress(Algo::Zstd, data, 8 << 20).unwrap()
}

fn boxed(bytes: &[u8]) -> Box<dyn BlockDevice> {
    Box::new(MemoryBackend::from_bytes(bytes.to_vec()))
}

fn read_all(ota: &mut BlockOta) -> Vec<u8> {
    let mut out = vec![0; ota.total_size() as usize];
    ota.read_at(0, &mut out).unwrap();
    out
}

fn assert_same(got: &[u8], want: &[u8], what: &str) {
    assert_eq!(got.len(), want.len(), "{what}: size");
    for (i, (a, b)) in got.chunks(BS).zip(want.chunks(BS)).enumerate() {
        assert!(a == b, "{what}: block {i} differs");
    }
}

fn command_counts(ota: &BlockOta) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for c in ota.commands() {
        let name = match c {
            Command::Erase(_) => "erase",
            Command::Zero(_) => "zero",
            Command::New(_) => "new",
            Command::Move { .. } => "move",
            Command::Patch {
                kind: PatchKind::Bsdiff,
                ..
            } => "bsdiff",
            Command::Patch {
                kind: PatchKind::Imgdiff,
                ..
            } => "imgdiff",
            Command::Stash { .. } => "stash",
            Command::Free { .. } => "free",
            Command::ComputeHashTree { .. } => "compute_hash_tree",
        };
        *m.entry(name).or_default() += 1;
    }
    m
}

#[test]
fn full_ota_every_version_and_compression() {
    let want = unzstd(NEW_ZST);
    for (i, list) in FULL_LISTS.iter().enumerate() {
        let version = i as u32 + 1;
        assert!(android_block_ota::probe(&mut MemoryBackend::from_bytes(list.to_vec())).unwrap());
        let br = FULL_BR[i];
        let plain = compression::decompress(Algo::Brotli, br, 8 << 20).unwrap();
        let mut variants = vec![
            ("brotli", br, NewDataCompression::Brotli),
            ("plain", &plain[..], NewDataCompression::None),
        ];
        if version == 4 {
            variants.push(("lzma", FULL_LZMA, NewDataCompression::Lzma));
        }
        for (what, data, explicit) in variants {
            // Detected, then stated.
            for compression in [None, Some(explicit)] {
                let mut options = Options::default().new_data(boxed(data));
                options.new_data_compression = compression;
                let mut ota = android_block_ota::open_with(boxed(list), options).unwrap();
                assert_eq!(ota.version(), version);
                assert_eq!(ota.block_size(), 4096);
                assert!(!ota.needs_source());
                assert_eq!(ota.new_data_blocks() as usize * BS, plain.len());
                let what = format!("v{version} {what}");
                assert_same(&read_all(&mut ota), &want, &what);
                ota.verify().unwrap();
            }
        }
        // The list alone: commands, and the blocks that need no data.
        let mut ota = android_block_ota::open(boxed(list)).unwrap();
        let counts = command_counts(&ota);
        assert_eq!(counts.keys().copied().collect::<Vec<_>>(), ["new", "zero"]);
        assert_eq!(ota.total_size(), want.len() as u64);
        let Some(Command::New(first)) =
            ota.commands().iter().find(|c| matches!(c, Command::New(_)))
        else {
            panic!("no new command");
        };
        let block = first.0[0].0;
        let mut buf = vec![0; BS];
        let err = ota.read_at(block * BLOCK_SIZE, &mut buf).unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
        // The last block of the image is free space: zero without any data.
        ota.read_at(want.len() as u64 - BLOCK_SIZE, &mut buf)
            .unwrap();
        assert!(buf.iter().all(|&b| b == 0));
    }
}

#[test]
fn full_ota_random_access() {
    let want = unzstd(NEW_ZST);
    for data in [FULL_BR[3], FULL_LZMA] {
        let mut ota = android_block_ota::open_with(
            boxed(FULL_LISTS[3]),
            Options::default().new_data(boxed(data)),
        )
        .unwrap();
        // Backwards and unaligned reads over the compressed stream.
        for (off, len) in [
            (300_000usize, 5000usize),
            (4000, 9000),
            (120_000, 1),
            (0, 70_000),
        ] {
            let mut buf = vec![0; len];
            ota.read_at(off as u64, &mut buf).unwrap();
            assert_eq!(buf, want[off..off + len], "{off}+{len}");
        }
        assert!(ota.read_at(want.len() as u64 - 1, &mut [0; 2]).is_err());
        let mut tail = Vec::new();
        ota.seek(SeekFrom::End(-5000)).unwrap();
        ota.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, want[want.len() - 5000..]);
    }
    // A truncated stream fails where its data runs out, not before.
    let cut = &FULL_BR[3][..FULL_BR[3].len() / 2];
    let mut ota = android_block_ota::open_with(
        boxed(FULL_LISTS[3]),
        Options::default().new_data(boxed(cut)),
    )
    .unwrap();
    let mut out = vec![0; want.len()];
    assert!(ota.read_at(0, &mut out).is_err());
}

#[test]
fn incremental_ota_every_version() {
    let old = unzstd(OLD_ZST);
    let want = unzstd(NEW_ZST);
    for i in 0..4 {
        let version = i as u32 + 1;
        let open = |source: Option<&[u8]>| {
            let mut options = Options::default()
                .new_data(boxed(INC_NEW[i]))
                .patch_data(boxed(INC_PATCH[i]));
            if let Some(s) = source {
                options = options.source(boxed(s));
            }
            android_block_ota::open_with(boxed(INC_LISTS[i]), options).unwrap()
        };
        let mut ota = open(Some(&old));
        assert_eq!(ota.version(), version);
        assert!(ota.needs_source());
        let counts = command_counts(&ota);
        for needed in ["move", "bsdiff", "imgdiff", "new"] {
            assert!(counts.contains_key(needed), "v{version}: {counts:?}");
        }
        if version >= 2 {
            assert!(counts.contains_key("stash"), "v{version}: {counts:?}");
            assert_eq!(counts.get("stash"), counts.get("free"), "v{version}");
            assert_ne!(ota.stash_limits(), (0, 0), "v{version}");
        }
        // Hashes are part of the list from version 3 on.
        for c in ota.commands() {
            match c {
                Command::Move { hash, .. } => assert_eq!(hash.is_some(), version >= 3),
                Command::Patch {
                    source_hash,
                    target_hash,
                    ..
                } => {
                    assert_eq!(source_hash.is_some(), version >= 3);
                    assert_eq!(
                        target_hash.as_ref().map(String::len),
                        source_hash.as_ref().map(|_| 40)
                    );
                }
                _ => {}
            }
        }
        assert_same(&read_all(&mut ota), &want, &format!("v{version}"));
        ota.verify().unwrap();
        // The imgdiff patches really carry DEFLATE chunks, at both zlib
        // levels the archives were written with.
        let levels = deflate_chunk_levels(INC_PATCH[i]);
        assert!(
            levels.contains(&6) && levels.contains(&9),
            "v{version}: {levels:?}"
        );
        // Patch results are reproducible out of order, too.
        let mut ota = open(Some(&old));
        for block in (0..want.len() / BS).rev() {
            let mut buf = vec![0; BS];
            ota.read_at((block * BS) as u64, &mut buf).unwrap();
            assert!(
                buf == want[block * BS..(block + 1) * BS],
                "v{version} block {block}"
            );
        }

        // Without the source image the dependent blocks cannot be read.
        let mut ota = open(None);
        let mut out = vec![0; ota.total_size() as usize];
        assert!(ota.read_at(0, &mut out).is_err());

        // The wrong source: detected through the hashes of version 3+.
        let mut wrong = old.clone();
        for b in wrong.iter_mut() {
            *b ^= 0x5a;
        }
        let mut ota = open(Some(&wrong));
        if version >= 3 {
            let err = ota.verify().unwrap_err();
            assert!(
                err.to_string().contains("hash mismatch"),
                "v{version}: {err}"
            );
            let mut out = vec![0; want.len()];
            assert!(ota.read_at(0, &mut out).is_err(), "v{version}");
        } else {
            let mut out = vec![0; want.len()];
            if ota.read_at(0, &mut out).is_ok() {
                assert_ne!(out, want);
            }
        }
    }
}

/// zlib levels of the DEFLATE chunks of every IMGDIFF2 patch in `patch`.
fn deflate_chunk_levels(patch: &[u8]) -> Vec<i32> {
    let i32_at = |at: usize| i32::from_le_bytes(patch[at..at + 4].try_into().unwrap());
    let mut levels = Vec::new();
    let mut from = 0;
    while let Some(found) = patch[from..].windows(8).position(|w| w == b"IMGDIFF2") {
        let start = from + found;
        let mut pos = start + 12;
        for _ in 0..i32_at(start + 8) {
            let ty = i32_at(pos);
            pos += 4;
            match ty {
                0 => pos += 24,
                2 => {
                    levels.push(i32_at(pos + 40));
                    pos += 60;
                }
                3 => pos += 4 + i32_at(pos) as usize,
                other => panic!("chunk type {other}"),
            }
        }
        from = start + 8;
    }
    levels
}

fn sha1_hex(data: &[u8]) -> String {
    Sha1::digest(data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn pattern(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (x >> 16) as u8
        })
        .collect()
}

#[test]
fn stash_source_forms() {
    let src = pattern(5, 8 * BS);
    let block = |i: usize| &src[i * BS..(i + 1) * BS];
    // Version 3: stash blocks 0-1 (ids are hashes), then build a 4-block
    // buffer from the stash (positions 2-4) and blocks 6-8 (positions 0-2)
    // and move it over blocks 0-4; finally a pure-stash move.
    let stash_a = sha1_hex(&src[..2 * BS]);
    let buffer = [block(6), block(7), block(0), block(1)].concat();
    let stash_b = sha1_hex(&src[4 * BS..6 * BS]);
    let list = format!(
        "3\n6\n2\n4\n\
         stash {stash_a} 2,0,2\n\
         stash {stash_b} 2,4,6\n\
         move {} 2,0,4 4 2,6,8 2,0,2 {stash_a}:2,2,4\n\
         free {stash_a}\n\
         move {stash_b} 2,6,8 2 - {stash_b}:2,0,2\n\
         free {stash_b}\n",
        sha1_hex(&buffer)
    );
    let want = [&buffer[..], block(4), block(5), block(4), block(5)].concat();
    let mut ota = android_block_ota::open_with(
        boxed(list.as_bytes()),
        Options::default().source(boxed(&src)),
    )
    .unwrap();
    assert_eq!(ota.stash_limits(), (2, 4));
    assert_eq!(ota.total_blocks(), 6);
    assert_eq!(read_all(&mut ota), want);
    ota.verify().unwrap();

    // A wrong move hash and a wrong stash hash are both reported.
    for (from, to) in [
        (sha1_hex(&buffer), "0".repeat(40)),
        (stash_b.clone(), "f".repeat(40)),
    ] {
        let bad = list.replace(&from, &to);
        let mut ota = android_block_ota::open_with(
            boxed(bad.as_bytes()),
            Options::default().source(boxed(&src)),
        )
        .unwrap();
        assert!(ota.verify().is_err());
    }

    // Version 2: numeric stash slots, reused after `free`.
    let list = "2\n4\n1\n2\n\
                stash 0 2,0,2\n\
                move 2,0,2 2 2,2,4\n\
                move 2,2,4 2 - 0:2,0,2\n\
                free 0\n\
                stash 0 2,6,7\n\
                move 2,7,8 1 - 0:2,0,1\n\
                free 0\n";
    let want = [
        block(2),
        block(3),
        block(0),
        block(1),
        block(4),
        block(5),
        block(6),
        block(6),
    ]
    .concat();
    let mut ota = android_block_ota::open_with(
        boxed(list.as_bytes()),
        Options::default().source(boxed(&src)),
    )
    .unwrap();
    assert_eq!(read_all(&mut ota), want);

    // Malformed lists are refused at open.
    for bad in [
        "2\n1\n0\n0\nmove 2,0,2 2 - 9:2,0,2\n", // unknown stash
        "2\n1\n0\n0\nmove 2,0,2 3 2,2,4\n",     // count mismatch
        "2\n1\n0\n0\nmove 2,0,2 2 2,2,4 2,0,1 0:2,1,2\n", // positions too small
        "3\n1\n0\n0\nmove 2,0,2 2 2,2,4\n",     // missing hash
        "1\n1\nfrobnicate 2,0,1\n",
        "5\n1\n0\n0\n",
        "4\n1\n0\n0\nabort\n",
        "1\n1\nzero 2,5,5\n",
    ] {
        assert!(
            android_block_ota::open_with(
                boxed(bad.as_bytes()),
                Options::default().source(boxed(&src))
            )
            .is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn compute_hash_tree_matches_avbtool() {
    // 300 data blocks, then the tree avbtool appended (16 KiB, two levels).
    let image = unzstd(VERITY_ZST);
    let data = &image[..300 * BS];
    // `avbtool info_image`: Root Digest of the fixture.
    let root = "ddafc5c78c5ede3de85d0d4c4bf0f44dddb11e2e41b5e39324751cd32022271b";
    let list = format!(
        "4\n304\n0\n0\nnew 2,0,300\n\
         compute_hash_tree 2,300,304 2,0,300 sha256 0123456789abcdef {root}\n"
    );
    let mut ota = android_block_ota::open_with(
        boxed(list.as_bytes()),
        Options::default().new_data(boxed(data)),
    )
    .unwrap();
    assert_eq!(command_counts(&ota).get("compute_hash_tree"), Some(&1));
    assert_same(&read_all(&mut ota), &image[..304 * BS], "hash tree");
    ota.verify().unwrap();

    // A different root hash fails the command.
    let bad = list.replace(root, &"0".repeat(64));
    let mut ota = android_block_ota::open_with(
        boxed(bad.as_bytes()),
        Options::default().new_data(boxed(data)),
    )
    .unwrap();
    let mut buf = vec![0; BS];
    assert!(ota.read_at(300 * BLOCK_SIZE, &mut buf).is_err());
    ota.read_at(0, &mut buf).unwrap();
    assert!(ota.verify().is_err());
}

#[test]
fn probe_rejects_foreign_data() {
    for bytes in [
        &b""[..],
        b"4",
        b"5\n10\n0\n0\nnew 2,0,1\n",
        b"3\nabc\n0\n0\n",
        b"1\n10\nhello world\n",
        b"\x7fELF\x02\x01\x01\x00",
        &[0u8; 600],
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
        assert!(!android_block_ota::probe(&mut dev).unwrap(), "{bytes:?}");
    }
    assert!(android_block_ota::probe(&mut MemoryBackend::from_bytes(b"1\n0\n".to_vec())).unwrap());
}

fn exercise(list: Vec<u8>, new_data: &[u8], patch: &[u8], source: &[u8]) {
    let _ = android_block_ota::probe(&mut MemoryBackend::from_bytes(list.clone()));
    let options = Options::default()
        .new_data(boxed(new_data))
        .patch_data(boxed(patch))
        .source(boxed(source));
    let Ok(mut ota) =
        android_block_ota::open_with(Box::new(MemoryBackend::from_bytes(list)), options)
    else {
        return;
    };
    let size = ota.total_size().min(4 << 20);
    let mut buf = vec![0; 1 << 16];
    let mut off = 0;
    while off < size {
        let n = (size - off).min(buf.len() as u64) as usize;
        let _ = ota.read_at(off, &mut buf[..n]);
        off += n as u64;
    }
}

#[test]
fn truncated_inputs_never_panic() {
    let old = unzstd(OLD_ZST);
    for i in [0, 3] {
        let list = INC_LISTS[i];
        for len in (0..list.len()).step_by(7) {
            exercise(list[..len].to_vec(), INC_NEW[i], INC_PATCH[i], &old);
        }
        for len in (0..INC_PATCH[i].len()).step_by(INC_PATCH[i].len() / 23 + 1) {
            exercise(list.to_vec(), INC_NEW[i], &INC_PATCH[i][..len], &old);
        }
        for len in (0..INC_NEW[i].len()).step_by(INC_NEW[i].len() / 13 + 1) {
            exercise(list.to_vec(), &INC_NEW[i][..len], INC_PATCH[i], &old);
        }
        exercise(
            list.to_vec(),
            INC_NEW[i],
            INC_PATCH[i],
            &old[..old.len() / 3],
        );
    }
    for len in (0..FULL_LZMA.len()).step_by(FULL_LZMA.len() / 17 + 1) {
        exercise(FULL_LISTS[3].to_vec(), &FULL_LZMA[..len], &[], &[]);
    }
}

#[test]
fn corrupted_inputs_never_panic() {
    let old = unzstd(OLD_ZST);
    // Transfer lists: every byte replaced by digits, separators and junk.
    for i in [1, 3] {
        let list = INC_LISTS[i];
        for pos in (0..list.len()).step_by(7) {
            for repl in [b'9', b',', b' ', b'\n', 0xff] {
                let mut bad = list.to_vec();
                bad[pos] = repl;
                exercise(bad, INC_NEW[i], INC_PATCH[i], &old);
            }
        }
    }
    // Patch data without list hashes (version 1): bsdiff and imgdiff
    // headers, control streams and DEFLATE chunk parameters.
    let patch = INC_PATCH[0];
    for pos in (0..patch.len()).step_by(patch.len() / 250 + 1) {
        let mut bad = patch.to_vec();
        bad[pos] ^= if pos % 2 == 0 { 0x01 } else { 0xf0 };
        exercise(INC_LISTS[0].to_vec(), INC_NEW[0], &bad, &old);
    }
    // Compressed new data.
    for (list, data) in [(FULL_LISTS[3], FULL_BR[3]), (FULL_LISTS[3], FULL_LZMA)] {
        for pos in (0..data.len()).step_by(data.len() / 40 + 1) {
            let mut bad = data.to_vec();
            bad[pos] ^= 0x10;
            exercise(list.to_vec(), &bad, &[], &[]);
        }
    }
}
