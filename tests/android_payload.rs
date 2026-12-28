//! Android OTA payload (`payload.bin`) reader tests against payloads written
//! by AOSP `delta_generator`.
//!
//! Fixtures (exact commands: `tests/android_payload_mkfixtures.sh`, inputs:
//! `tests/android_payload_inputs.py`) come from otatools.zip of
//! ci.android.com build 17174557 (aosp-android-latest-release,
//! aosp_cf_x86_64_only_phone-userdebug), run in
//! `docker run --rm --platform linux/amd64 amd64/debian:stable-slim`:
//!
//! - `full.bin`: full payload of two raw partitions, `--chunk_size=8192`:
//!   REPLACE, REPLACE_BZ, REPLACE_XZ.
//! - `full_zstd.bin`: the same with `--enable_replace_zstd`: REPLACE_ZSTD.
//! - `delta_m3.bin`: delta between two ext4 images (`mke2fs -d`), minor
//!   version 3: SOURCE_COPY, SOURCE_BSDIFF (BSDIFF40), REPLACE_BZ.
//! - `delta_m9.bin`: the same images, minor version 9: SOURCE_COPY, ZERO,
//!   BROTLI_BSDIFF (BSDF2), PUFFDIFF (a zip and a gzip file), REPLACE_BZ.
//! - `delta_verity.bin`: delta between two `avbtool add_hashtree_footer`
//!   images; the manifest leaves the hash tree (two levels) and the FEC
//!   data (two rounds) to the updater. Signed with an RSA-2048 key
//!   (`payload.sig`, `meta.sig` are the raw signatures).
//! - `old.img.zst`, `new.img.zst`, `verity_{old,new}.img.zst`: the source
//!   and expected target images, zstd-compressed (hence the `zstd` gate; the
//!   other codec gates are the operation types above).
//! - `zucchini_raw.patch.br`: `zucchini -gen -raw` patch compressed by the
//!   AOSP `brotli` tool.
//!
//! delta_generator never emits DISCARD, and only emits ZUCCHINI for
//! executables (which need Zucchini's disassemblers, unsupported here), so
//! DISCARD, a raw ZUCCHINI operation and the refused operation types are
//! covered by payloads assembled in the test around real tool output.
#![cfg(all(
    feature = "android-payload",
    feature = "zstd",
    feature = "xz",
    feature = "bzip2",
    feature = "brotli"
))]

use fstool::Error;
use fstool::block::{BlockDevice, MemoryBackend};
use fstool::compression::{self, Algo};
use fstool::fs::android_payload::{self, AndroidPayload, OperationType, Options};
use fstool::fs::{EntryKind, Filesystem};
use purecrypto::hash::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const FULL: &[u8] = include_bytes!("android_payload_full.bin");
const FULL_ZSTD: &[u8] = include_bytes!("android_payload_full_zstd.bin");
const DELTA_M3: &[u8] = include_bytes!("android_payload_delta_m3.bin");
const DELTA_M9: &[u8] = include_bytes!("android_payload_delta_m9.bin");
const DELTA_VERITY: &[u8] = include_bytes!("android_payload_delta_verity.bin");
const OLD_ZST: &[u8] = include_bytes!("android_payload_old.img.zst");
const NEW_ZST: &[u8] = include_bytes!("android_payload_new.img.zst");
const VERITY_OLD_ZST: &[u8] = include_bytes!("android_payload_verity_old.img.zst");
const VERITY_NEW_ZST: &[u8] = include_bytes!("android_payload_verity_new.img.zst");
const PAYLOAD_SIG: &[u8] = include_bytes!("android_payload_payload.sig");
const META_SIG: &[u8] = include_bytes!("android_payload_meta.sig");
const ZUCCHINI_BR: &[u8] = include_bytes!("android_payload_zucchini_raw.patch.br");

fn unzstd(data: &[u8]) -> Vec<u8> {
    compression::decompress(Algo::Zstd, data, 8 << 20).unwrap()
}

fn lcg(x: u32) -> u32 {
    x.wrapping_mul(1_103_515_245).wrapping_add(12345)
}

/// `gen()` of the input script.
fn pattern(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = lcg(x);
            (x >> 16) as u8
        })
        .collect()
}

/// `lines()` of the input script.
fn lines(prefix: &str, seed: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut x, mut i) = (seed, 0);
    while out.len() < len {
        x = lcg(x);
        out.extend_from_slice(format!("{prefix} {i:05} {x:08x}\n").as_bytes());
        i += 1;
    }
    out.truncate(len);
    out
}

fn full_boot() -> Vec<u8> {
    [pattern(21, 20480), vec![0; 16384], lines("boot", 22, 28672)].concat()
}

fn full_vendor() -> Vec<u8> {
    let mut tail = Vec::new();
    for i in 0..2000 {
        tail.extend_from_slice(format!("vendor line {i:05}\n").as_bytes());
    }
    tail.truncate(24576);
    [lines("vendor", 23, 40960), tail].concat()
}

fn op_counts(p: &AndroidPayload) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for part in &p.manifest().partitions {
        for op in &part.operations {
            *m.entry(op.op_type.name()).or_default() += 1;
        }
    }
    m
}

fn read_all(p: &AndroidPayload, dev: &mut MemoryBackend, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    p.open_partition(dev, name)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn boxed(bytes: &[u8]) -> Box<dyn BlockDevice> {
    Box::new(MemoryBackend::from_bytes(bytes.to_vec()))
}

fn assert_same(got: &[u8], want: &[u8], what: &str) {
    assert_eq!(got.len(), want.len(), "{what}: size");
    for (i, (a, b)) in got.chunks(4096).zip(want.chunks(4096)).enumerate() {
        assert!(a == b, "{what}: block {i} differs");
    }
}

#[test]
fn full_payload() {
    let mut dev = MemoryBackend::from_bytes(FULL.to_vec());
    assert!(android_payload::probe(&mut dev).unwrap());
    let p = AndroidPayload::open(&mut dev).unwrap();
    let h = p.header();
    assert_eq!((h.version, h.metadata_signature_size), (2, 0));
    assert_eq!(h.data_offset, 24 + h.manifest_size);
    let m = p.manifest();
    assert_eq!(
        (m.block_size, m.minor_version, m.partial_update),
        (4096, 0, false)
    );
    assert!(!p.is_delta());
    assert!(p.metadata_signatures().is_empty() && p.payload_signatures().is_empty());
    let names: Vec<_> = m
        .partitions
        .iter()
        .map(|u| u.partition_name.as_str())
        .collect();
    assert_eq!(names, ["boot", "vendor"]);
    for u in &m.partitions {
        let info = u.new_partition_info.as_ref().unwrap();
        assert_eq!((info.size, info.hash.len()), (65536, 32));
        assert!(u.old_partition_info.is_none());
        for op in &u.operations {
            assert_eq!(op.data_sha256_hash.len(), 32);
        }
    }
    let counts = op_counts(&p);
    assert_eq!(
        counts.keys().copied().collect::<Vec<_>>(),
        ["REPLACE", "REPLACE_BZ", "REPLACE_XZ"]
    );

    assert_eq!(p.partition_size("boot"), Some(65536));
    assert_eq!(p.partition_size("nope"), None);
    assert_same(&read_all(&p, &mut dev, "boot"), &full_boot(), "boot");
    assert_same(&read_all(&p, &mut dev, "vendor"), &full_vendor(), "vendor");
    p.verify(&mut dev).unwrap();
    assert!(p.open_partition(&mut dev, "system").is_err());

    // Random access across operation boundaries, through the file API.
    let want = full_boot();
    let mut r = p.open_file_reader(&mut dev, "/boot.img").unwrap();
    for (off, len) in [
        (8000usize, 400usize),
        (20000, 9000),
        (65530, 6),
        (1, 1),
        (36000, 20000),
    ] {
        r.seek(SeekFrom::Start(off as u64)).unwrap();
        let mut buf = vec![0; len];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf, want[off..off + len], "{off}+{len}");
    }
    r.seek(SeekFrom::End(0)).unwrap();
    assert_eq!(r.read(&mut [0; 8]).unwrap(), 0);
}

#[test]
fn zstd_replace_operations() {
    let mut dev = MemoryBackend::from_bytes(FULL_ZSTD.to_vec());
    let p = AndroidPayload::open(&mut dev).unwrap();
    let counts = op_counts(&p);
    assert!(counts["REPLACE_ZSTD"] >= 4, "{counts:?}");
    assert_same(&read_all(&p, &mut dev, "boot"), &full_boot(), "boot");
    assert_same(&read_all(&p, &mut dev, "vendor"), &full_vendor(), "vendor");
    p.verify(&mut dev).unwrap();
}

#[test]
fn filesystem_trait() {
    let mut dev = MemoryBackend::from_bytes(FULL.to_vec());
    let mut fs = AndroidPayload::open(&mut dev).unwrap();
    let root = fs.getattr(&mut dev, Path::new("/")).unwrap();
    assert_eq!(
        (root.kind, root.mode, root.inode),
        (EntryKind::Dir, 0o555, 1)
    );
    let entries = fs.list(&mut dev, Path::new("/")).unwrap();
    let listed: Vec<_> = entries
        .iter()
        .map(|e| (e.name.as_str(), e.kind, e.size, e.inode))
        .collect();
    assert_eq!(
        listed,
        [
            ("boot.img", EntryKind::Regular, 65536, 2),
            ("vendor.img", EntryKind::Regular, 65536, 3)
        ]
    );
    let a = fs.getattr(&mut dev, Path::new("/vendor.img")).unwrap();
    assert_eq!(
        (a.kind, a.mode, a.size, a.nlink),
        (EntryKind::Regular, 0o444, 65536, 1)
    );
    assert!(fs.getattr(&mut dev, Path::new("/vendor")).is_err());
    assert!(fs.list(&mut dev, Path::new("/boot.img")).is_err());
    assert!(Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/boot.img")).is_err());
    assert!(fs.remove(&mut dev, Path::new("/boot.img")).is_err());
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(
        (st.block_size, st.blocks, st.blocks_free, st.inodes),
        (4096, 32, 0, 3)
    );
    let mut out = Vec::new();
    fs.read_file(&mut dev, Path::new("/vendor.img"))
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_same(&out, &full_vendor(), "vendor");
    let r = fs.open_file_ro(&mut dev, Path::new("/boot.img")).unwrap();
    assert_eq!(r.len(), 65536);
}

#[test]
fn delta_payloads() {
    let old = unzstd(OLD_ZST);
    let new = unzstd(NEW_ZST);
    for (name, bin, expect) in [
        (
            "minor 3",
            DELTA_M3,
            &["REPLACE_BZ", "SOURCE_BSDIFF", "SOURCE_COPY"][..],
        ),
        (
            "minor 9",
            DELTA_M9,
            &[
                "BROTLI_BSDIFF",
                "PUFFDIFF",
                "REPLACE_BZ",
                "SOURCE_COPY",
                "ZERO",
            ][..],
        ),
    ] {
        // Metadata is available without the source; data is not.
        let mut dev = MemoryBackend::from_bytes(bin.to_vec());
        let p = AndroidPayload::open(&mut dev).unwrap();
        assert!(p.is_delta());
        assert_eq!(
            op_counts(&p).keys().copied().collect::<Vec<_>>(),
            expect,
            "{name}"
        );
        let u = &p.manifest().partitions[0];
        assert_eq!(u.partition_name, "system");
        assert_eq!(
            u.old_partition_info.as_ref().unwrap().size,
            old.len() as u64
        );
        assert_eq!(
            u.old_partition_info.as_ref().unwrap().hash[..],
            Sha256::digest(&old)[..]
        );
        assert_eq!(
            u.new_partition_info.as_ref().unwrap().hash[..],
            Sha256::digest(&new)[..]
        );
        let mut buf = vec![0; new.len()];
        let err = p
            .open_partition(&mut dev, "system")
            .unwrap()
            .read_exact(&mut buf)
            .unwrap_err();
        assert!(err.to_string().contains("source image"), "{name}: {err}");

        // The right source reproduces the target image exactly.
        let options = Options::default().source("system_a", boxed(&old));
        let p = AndroidPayload::open_with(&mut dev, options).unwrap();
        assert_same(&read_all(&p, &mut dev, "system"), &new, name);
        p.verify_partition(&mut dev, "system").unwrap();

        // A different source is caught by the per-operation source hashes.
        let mut wrong = old.clone();
        for b in wrong.iter_mut() {
            *b = b.wrapping_add(1);
        }
        let options = Options::default().source("system", boxed(&wrong));
        let p = AndroidPayload::open_with(&mut dev, options).unwrap();
        let err = p
            .open_partition(&mut dev, "system")
            .unwrap()
            .read_exact(&mut buf)
            .unwrap_err();
        assert!(err.to_string().contains("hash mismatch"), "{name}: {err}");
        assert!(p.verify(&mut dev).is_err());
    }
}

#[test]
fn verity_hash_tree_fec_and_signatures() {
    let old = unzstd(VERITY_OLD_ZST);
    let new = unzstd(VERITY_NEW_ZST);
    let mut dev = MemoryBackend::from_bytes(DELTA_VERITY.to_vec());
    let p =
        AndroidPayload::open_with(&mut dev, Options::default().source("odm", boxed(&old))).unwrap();
    let u = &p.manifest().partitions[0];
    let ext = |e: &Option<android_payload::manifest::Extent>| {
        let e = e.unwrap();
        (e.start_block, e.num_blocks)
    };
    assert_eq!(ext(&u.hash_tree_data_extent), (0, 300));
    assert_eq!(ext(&u.hash_tree_extent), (300, 4));
    assert_eq!(ext(&u.fec_data_extent), (0, 304));
    assert_eq!(ext(&u.fec_extent), (304, 4));
    assert_eq!((u.fec_roots, u.hash_tree_algorithm.as_str()), (2, "sha256"));
    assert_eq!(
        u.hash_tree_salt,
        [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
    );
    // No operation writes the tree or the parity blocks.
    for op in &u.operations {
        for e in &op.dst_extents {
            assert!(e.start_block + e.num_blocks <= 300 || e.start_block >= 308);
        }
    }
    let got = read_all(&p, &mut dev, "odm");
    assert_same(&got, &new, "odm");
    // The computed regions are not trivially zero.
    assert!(got[300 * 4096..308 * 4096].iter().any(|&b| b != 0));
    p.verify(&mut dev).unwrap();

    // Reading only the FEC region computes it (and the tree) on demand.
    let mut r = p.open_partition(&mut dev, "odm").unwrap();
    r.seek(SeekFrom::Start(305 * 4096 + 17)).unwrap();
    let mut buf = vec![0; 5000];
    r.read_exact(&mut buf).unwrap();
    assert_eq!(buf, new[305 * 4096 + 17..305 * 4096 + 5017]);

    assert_eq!(p.header().metadata_signature_size as usize, 256 + 11);
    let meta = p.metadata_signatures();
    assert_eq!(meta.len(), 1);
    assert_eq!(meta[0].data, META_SIG);
    assert_eq!(meta[0].unpadded_signature_size, Some(256));
    let sigs = p.payload_signatures();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].data, PAYLOAD_SIG);
    let m = p.manifest();
    assert_eq!(m.signatures_size, Some(256 + 11));
    assert!(m.signatures_offset.is_some());
}

// ---------------------------------------------------------------------------
// Payloads assembled in the test
// ---------------------------------------------------------------------------

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn field_varint(out: &mut Vec<u8>, field: u32, v: u64) {
    varint(out, u64::from(field) << 3);
    varint(out, v);
}

fn field_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    varint(out, u64::from(field) << 3 | 2);
    varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn extent(start: u64, blocks: u64) -> Vec<u8> {
    let mut e = Vec::new();
    field_varint(&mut e, 1, start);
    field_varint(&mut e, 2, blocks);
    e
}

struct Op<'a> {
    ty: u64,
    data: &'a [u8],
    src: &'a [(u64, u64)],
    dst: &'a [(u64, u64)],
    src_hash: Option<&'a [u8]>,
}

/// A one-partition payload (`part`, 4096-byte blocks) from `ops`.
fn build(ops: &[Op<'_>], new_size: u64, new_hash: &[u8]) -> Vec<u8> {
    let mut blobs = Vec::new();
    let mut part = Vec::new();
    field_bytes(&mut part, 1, b"part");
    let mut info = Vec::new();
    field_varint(&mut info, 1, new_size);
    field_bytes(&mut info, 2, new_hash);
    field_bytes(&mut part, 7, &info);
    for op in ops {
        let mut o = Vec::new();
        field_varint(&mut o, 1, op.ty);
        if !op.data.is_empty() {
            field_varint(&mut o, 2, blobs.len() as u64);
            field_varint(&mut o, 3, op.data.len() as u64);
            field_bytes(&mut o, 8, &Sha256::digest(op.data)[..]);
            blobs.extend_from_slice(op.data);
        }
        for &(s, n) in op.src {
            field_bytes(&mut o, 4, &extent(s, n));
        }
        for &(s, n) in op.dst {
            field_bytes(&mut o, 6, &extent(s, n));
        }
        if let Some(h) = op.src_hash {
            field_bytes(&mut o, 9, h);
        }
        field_bytes(&mut part, 8, &o);
    }
    let mut manifest = Vec::new();
    field_varint(&mut manifest, 3, 4096);
    field_varint(&mut manifest, 12, 8);
    field_bytes(&mut manifest, 13, &part);
    let mut out = b"CrAU".to_vec();
    out.extend_from_slice(&2u64.to_be_bytes());
    out.extend_from_slice(&(manifest.len() as u64).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&manifest);
    out.extend_from_slice(&blobs);
    out
}

fn pad(mut data: Vec<u8>, to: usize) -> Vec<u8> {
    data.resize(to, 0);
    data
}

/// Wrap a raw inner patch in a puffin container without DEFLATE streams.
fn puf1(src_len: u64, dst_len: u64, kind: u64, raw: &[u8]) -> Vec<u8> {
    let stream = |len: u64| {
        let mut s = Vec::new();
        field_varint(&mut s, 3, len);
        s
    };
    let mut header = Vec::new();
    field_varint(&mut header, 1, 1);
    field_bytes(&mut header, 2, &stream(src_len));
    field_bytes(&mut header, 3, &stream(dst_len));
    field_varint(&mut header, 4, kind);
    let mut out = b"PUF1".to_vec();
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(raw);
    out
}

fn zucchini_sides() -> (Vec<u8>, Vec<u8>) {
    let old = lines("zucc", 61, 20000);
    let mut new = old.clone();
    let mut x = 62u32;
    for _ in 0..10 {
        x = lcg(x);
        let pos = (x >> 8) as usize % (new.len() - 8);
        new[pos..pos + 4].copy_from_slice(b"EDIT");
    }
    new.extend_from_slice(&lines("tail", 63, 500));
    (old, new)
}

#[test]
fn discard_zero_and_replace_in_a_built_payload() {
    let data = pattern(71, 8192);
    // Blocks: 0-1 REPLACE, 2 ZERO, 3 DISCARD, 4 unwritten, 5 REPLACE (short
    // blob: the rest of the block reads as zeroes).
    let tail = b"short tail".to_vec();
    let ops = [
        Op {
            ty: 0,
            data: &data,
            src: &[],
            dst: &[(0, 2)],
            src_hash: None,
        },
        Op {
            ty: 6,
            data: &[],
            src: &[],
            dst: &[(2, 1)],
            src_hash: None,
        },
        Op {
            ty: 7,
            data: &[],
            src: &[],
            dst: &[(3, 1)],
            src_hash: None,
        },
        Op {
            ty: 0,
            data: &tail,
            src: &[],
            dst: &[(5, 1)],
            src_hash: None,
        },
    ];
    let want = [data.clone(), vec![0; 3 * 4096], pad(tail.clone(), 4096)].concat();
    let payload = build(&ops, want.len() as u64, &Sha256::digest(&want)[..]);
    let mut dev = MemoryBackend::from_bytes(payload.clone());
    let p = AndroidPayload::open(&mut dev).unwrap();
    assert_eq!(
        op_counts(&p).into_iter().collect::<Vec<_>>(),
        [("DISCARD", 1), ("REPLACE", 2), ("ZERO", 1)]
    );
    assert_eq!(read_all(&p, &mut dev, "part"), want);
    p.verify(&mut dev).unwrap();

    // A flipped data byte fails the operation hash, on first touch.
    let mut bad = payload.clone();
    let last = bad.len() - tail.len() - 1;
    bad[last] ^= 1;
    let mut dev = MemoryBackend::from_bytes(bad);
    let p = AndroidPayload::open(&mut dev).unwrap();
    let mut r = p.open_partition(&mut dev, "part").unwrap();
    let mut buf = vec![0; 4096];
    let err = r.read_exact(&mut buf).unwrap_err();
    assert!(err.to_string().contains("hash mismatch"), "{err}");
    // Blocks of other operations still read.
    r.seek(SeekFrom::Start(2 * 4096)).unwrap();
    r.read_exact(&mut buf).unwrap();
    assert!(p.verify(&mut dev).is_err());

    // A wrong partition hash is reported by verify only.
    let payload = build(&ops, want.len() as u64, &[0; 32]);
    let mut dev = MemoryBackend::from_bytes(payload);
    let p = AndroidPayload::open(&mut dev).unwrap();
    assert_eq!(read_all(&p, &mut dev, "part"), want);
    let err = p.verify_partition(&mut dev, "part").unwrap_err();
    assert!(matches!(err, Error::InvalidImage(_)), "{err}");

    // Overlapping destination extents are refused at open.
    let ops = [
        Op {
            ty: 6,
            data: &[],
            src: &[],
            dst: &[(0, 2)],
            src_hash: None,
        },
        Op {
            ty: 6,
            data: &[],
            src: &[],
            dst: &[(1, 2)],
            src_hash: None,
        },
    ];
    let payload = build(&ops, 3 * 4096, &[0; 32]);
    assert!(AndroidPayload::open(&mut MemoryBackend::from_bytes(payload)).is_err());
}

#[test]
fn raw_zucchini_patch_in_built_payloads() {
    let (old, new) = zucchini_sides();
    let src = pad(old.clone(), 5 * 4096);
    let want = pad(new.clone(), 6 * 4096);
    let src_hash = Sha256::digest(&src);
    let want_hash = Sha256::digest(&want);
    // Operation types ZUCCHINI (11) and PUFFDIFF (9) share the container.
    for ty in [11, 9] {
        let blob = puf1(old.len() as u64, new.len() as u64, 1, ZUCCHINI_BR);
        let ops = [Op {
            ty,
            data: &blob,
            src: &[(0, 5)],
            dst: &[(0, 6)],
            src_hash: Some(&src_hash[..]),
        }];
        let payload = build(&ops, want.len() as u64, &want_hash[..]);
        let mut dev = MemoryBackend::from_bytes(payload);
        let p = AndroidPayload::open_with(&mut dev, Options::default().source("part", boxed(&src)))
            .unwrap();
        assert_same(&read_all(&p, &mut dev, "part"), &want, "zucchini");
        p.verify(&mut dev).unwrap();
    }

    // An element of an executable type cannot be applied; say so.
    let mut patch = compression::decompress(Algo::Brotli, ZUCCHINI_BR, 1 << 20).unwrap();
    assert_eq!(&patch[..4], b"Zucc");
    let at = 24 + 4 + 16;
    assert_eq!(&patch[at..at + 4], b"NoOp");
    patch[at..at + 4].copy_from_slice(b"EA64");
    let br = compression::compress(Algo::Brotli, &patch).unwrap();
    let blob = puf1(old.len() as u64, new.len() as u64, 1, &br);
    let ops = [Op {
        ty: 11,
        data: &blob,
        src: &[(0, 5)],
        dst: &[(0, 6)],
        src_hash: None,
    }];
    let payload = build(&ops, want.len() as u64, &want_hash[..]);
    let mut dev = MemoryBackend::from_bytes(payload);
    let p = AndroidPayload::open_with(&mut dev, Options::default().source("part", boxed(&src)))
        .unwrap();
    let err = p.verify(&mut dev).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");

    // The patch is bound to its source by size and CRC.
    let mut other = src.clone();
    other[100] ^= 1;
    let blob = puf1(old.len() as u64, new.len() as u64, 1, ZUCCHINI_BR);
    let ops = [Op {
        ty: 11,
        data: &blob,
        src: &[(0, 5)],
        dst: &[(0, 6)],
        src_hash: None,
    }];
    let payload = build(&ops, want.len() as u64, &want_hash[..]);
    let mut dev = MemoryBackend::from_bytes(payload);
    let p = AndroidPayload::open_with(&mut dev, Options::default().source("part", boxed(&other)))
        .unwrap();
    assert!(matches!(
        p.verify(&mut dev).unwrap_err(),
        Error::InvalidImage(_)
    ));
}

#[test]
fn refused_operation_types() {
    let src = pattern(81, 4096);
    for ty in [2u64, 3, 12, 13, 99] {
        let ops = [Op {
            ty,
            data: b"x",
            src: &[(0, 1)],
            dst: &[(0, 1)],
            src_hash: None,
        }];
        let payload = build(&ops, 4096, &[0; 32]);
        let mut dev = MemoryBackend::from_bytes(payload);
        let p = AndroidPayload::open_with(&mut dev, Options::default().source("part", boxed(&src)))
            .unwrap();
        let op = &p.manifest().partitions[0].operations[0];
        if ty == 99 {
            assert_eq!(op.op_type, OperationType::Unknown(99));
        }
        let err = p.verify(&mut dev).unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "type {ty}: {err}");
    }
}

#[test]
fn reader_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<AndroidPayload>();
}

#[test]
fn probe_rejects_foreign_data() {
    for bytes in [
        vec![],
        vec![0; 64],
        b"CrAU\0\0\0\0\0\0\0\x01 and more data here".to_vec(),
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!android_payload::probe(&mut dev).unwrap());
        assert!(AndroidPayload::open(&mut dev).is_err());
    }
}

fn exercise(payload: Vec<u8>, source: Option<(&str, &[u8])>) {
    let mut dev = MemoryBackend::from_bytes(payload);
    let _ = android_payload::probe(&mut dev);
    let mut options = Options::default();
    if let Some((name, bytes)) = source {
        options = options.source(name, boxed(bytes));
    }
    let Ok(p) = AndroidPayload::open_with(&mut dev, options) else {
        return;
    };
    let Ok(entries) = p.list_path(&mut dev, "/") else {
        return;
    };
    for e in entries {
        let Ok(mut r) = p.open_file_reader(&mut dev, &e.name) else {
            continue;
        };
        // Bounded: a corrupted manifest may declare a huge partition.
        let mut buf = vec![0; 1 << 16];
        let mut total = 0usize;
        while total < 4 << 20 {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    }
}

#[test]
fn truncated_payloads_never_panic() {
    let old = unzstd(OLD_ZST);
    for len in (0..FULL.len()).step_by(1999).chain(0..40) {
        exercise(FULL[..len].to_vec(), None);
    }
    for len in (0..DELTA_M9.len()).step_by(997) {
        exercise(DELTA_M9[..len].to_vec(), Some(("system", &old)));
    }
    // A truncated source image.
    for len in (0..old.len()).step_by(65536) {
        exercise(DELTA_M9.to_vec(), Some(("system", &old[..len])));
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    let old = unzstd(OLD_ZST);
    let verity_old = unzstd(VERITY_OLD_ZST);
    // Header and manifest of each payload, byte by byte.
    for (bin, source) in [
        (FULL, None),
        (DELTA_M9, Some(("system", &old[..]))),
        (DELTA_VERITY, Some(("odm", &verity_old[..]))),
    ] {
        let manifest_size = u64::from_be_bytes(bin[12..20].try_into().unwrap()) as usize;
        // The first 64 bytes densely, the rest sampled with a stride
        // coprime to the field layout.
        let step = if source.is_some() { 7 } else { 3 };
        for pos in (0..64).chain((64..24 + manifest_size).step_by(step)) {
            let mut bad = bin.to_vec();
            bad[pos] ^= if pos % 2 == 0 { 0x01 } else { 0x80 };
            exercise(bad, source);
        }
    }
    // Operation blobs: compressed streams, bsdiff and puffin patches.
    let data = 24 + u64::from_be_bytes(DELTA_M9[12..20].try_into().unwrap()) as usize;
    for pos in (data..DELTA_M9.len()).step_by(101) {
        let mut bad = DELTA_M9.to_vec();
        bad[pos] ^= 0x55;
        // Without hashes the damage reaches the decoders.
        exercise(strip_hashes(&bad), Some(("system", &old)));
    }
    let data = 24 + u64::from_be_bytes(DELTA_M3[12..20].try_into().unwrap()) as usize;
    for pos in (data..DELTA_M3.len()).step_by(401) {
        let mut bad = DELTA_M3.to_vec();
        bad[pos] ^= 0x55;
        exercise(strip_hashes(&bad), Some(("system", &old)));
    }
}

/// Rewrite the field tags of the 32-byte hashes inside every operation so
/// the reader sees no `data_sha256_hash` (the bytes stay, as an unknown
/// field): corrupted blobs then reach the patch decoders.
fn strip_hashes(payload: &[u8]) -> Vec<u8> {
    let mut out = payload.to_vec();
    let manifest_size = u64::from_be_bytes(out[12..20].try_into().unwrap()) as usize;
    let manifest = &mut out[24..24 + manifest_size];
    // Field 8, length-delimited, 32 bytes: 0x42 0x20.
    let mut i = 0;
    while i + 34 <= manifest.len() {
        if manifest[i] == 0x42 && manifest[i + 1] == 0x20 {
            // Field 15 is unused inside InstallOperation and keeps the tag
            // one byte long.
            manifest[i] = 0x7a;
            i += 34;
        } else {
            i += 1;
        }
    }
    out
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = fstool::block::MemoryBackend::from_bytes(FULL.to_vec());
    assert_eq!(
        inspect::detect_fs(&mut dev).unwrap(),
        FsKind::AndroidPayload
    );
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "android-payload");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
