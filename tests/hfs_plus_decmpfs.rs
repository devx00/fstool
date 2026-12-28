//! HFSCompression (decmpfs) read path on HFS+: LZVN (types 7 and 8) and
//! LZFSE (types 11 and 12), against a volume no fstool code wrote.
//!
//! # Fixture: `tests/hfs_plus_decmpfs_volume.simg`
//!
//! A 4 MiB HFS+ volume (512-byte allocation blocks) stored as an Android
//! sparse image. Built by `tests/hfs_plus_decmpfs_build.sh` (which holds
//! the exact commands) with `tests/hfs_plus_decmpfs_pack.c`, as root in a
//! privileged `ubuntu:24.04` (arm64) container on a Linux 6.8.0-100-generic
//! kernel, never on macOS:
//!
//! * `mkfs.hfsplus -b 512 -v decmpfs` — hfsprogs 540.1.linux3-5build3.
//! * Files, directories, the symlink, owners/modes/times, the attributes
//!   B-tree and every `com.apple.decmpfs` record (set with `setfattr -n
//!   osx.com.apple.decmpfs`, attr 2.5.2) — the kernel's hfsplus driver
//!   (`hfsplus.ko` and `nls_utf8.ko` of linux-modules{,-extra}-6.8.0-100-generic).
//! * Compressed payloads — the LZFSE reference implementation,
//!   <https://github.com/lzfse/lzfse> at e634ca58b482: `lzfse_encode_buffer`
//!   for LZFSE, its `lzvn_encode_buffer` for the raw LZVN streams; built
//!   with gcc 13.2.0.
//! * Hand-built parts, because Linux can do neither: the decmpfs framing
//!   around those payloads (16-byte header, chunk offset table, the 0x06
//!   marker before a chunk LZVN did not shrink) is assembled by
//!   `hfs_plus_decmpfs_pack.c`; the resource-fork bytes are written by the
//!   driver as each file's data fork, and a python step then swaps the two
//!   fork descriptors in the file's catalog record and sets `UF_COMPRESSED`.
//!   `fsck.hfsplus` (same hfsprogs) reports the result OK.
//! * `img2simg` — android-sdk-libsparse-utils 1:34.0.4-1build3.
//!
//! None of this was produced by macOS: the framing follows the published
//! descriptions of what macOS writes, it is not macOS output.
//!
//! # Layout
//!
//! `/lzvn/*` (types 7 / 8) and `/lzfse/*` (types 11 / 12) hold the same
//! twelve files; `inline_*` and `empty*` keep their payload in the
//! attribute, `rsrc_*` in the resource fork:
//!
//! | file           | bytes   | what it covers                               |
//! |----------------|--------:|----------------------------------------------|
//! | `empty`        |       0 | the encoder's payload for no data            |
//! | `empty_bare`   |       0 | header only, no payload at all               |
//! | `empty_rsrc`   |       0 | resource-fork type, table with no chunks     |
//! | `inline_text`  |     700 | compressed inline                            |
//! | `inline_raw`   |     300 | stored inline (0x06 marker / `bvx-` block)   |
//! | `inline_big`   |  60 000 | large file in a small attribute              |
//! | `rsrc_one`     |  20 000 | one chunk                                    |
//! | `rsrc_64k`     |  65 536 | exactly one full chunk                       |
//! | `rsrc_64k1`    |  65 537 | a second chunk of one (stored) byte          |
//! | `rsrc_128k`    | 131 072 | exactly two full chunks                      |
//! | `rsrc_multi`   | 200 000 | four chunks, the second a full stored one    |
//! | `rsrc_rawtail` |  67 036 | a short stored chunk at the end              |
//!
//! `/plain.txt` is an ordinary file, `/link` a symlink to it.

#![cfg(feature = "hfs-plus")]

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use fstool::block::{AndroidSparse, BlockDevice, MemoryBackend};
use fstool::fs::hfs_plus::HfsPlus;
use fstool::fs::{EntryKind, Filesystem};

const CHUNK: usize = 65_536;

fn image() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/hfs_plus_decmpfs_volume.simg");
    let mut sparse = AndroidSparse::open(&path).unwrap();
    let mut bytes = vec![0u8; sparse.total_size() as usize];
    sparse.read_at(0, &mut bytes).unwrap();
    bytes
}

// The generators of tests/hfs_plus_decmpfs_build.sh.

fn text(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 80);
    let mut i = 0;
    while out.len() < n {
        out.extend_from_slice(
            format!("{i:07} decmpfs fixture line; the quick brown fox jumps over the lazy dog\n")
                .as_bytes(),
        );
        i += 1;
    }
    out.truncate(n);
    out
}

fn cyc(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn noise(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

/// Every compressed file of one codec directory with its source bytes.
fn files() -> Vec<(&'static str, Vec<u8>)> {
    let multi = [text(CHUNK), noise(CHUNK, 2), cyc(CHUNK), text(3392)].concat();
    let rawtail = [cyc(CHUNK), noise(1500, 3)].concat();
    vec![
        ("empty", Vec::new()),
        ("empty_bare", Vec::new()),
        ("empty_rsrc", Vec::new()),
        ("inline_text", text(700)),
        ("inline_raw", noise(300, 1)),
        ("inline_big", cyc(60_000)),
        ("rsrc_one", text(20_000)),
        ("rsrc_64k", text(CHUNK)),
        ("rsrc_64k1", text(CHUNK + 1)),
        ("rsrc_128k", text(2 * CHUNK)),
        ("rsrc_multi", multi),
        ("rsrc_rawtail", rawtail),
    ]
}

/// The codec directories this build can decode, with the inline and
/// resource-fork type numbers.
fn codecs() -> Vec<(&'static str, u32, u32)> {
    let mut v = vec![("lzvn", 7, 8)];
    if cfg!(feature = "lzfse") {
        v.push(("lzfse", 11, 12));
    }
    v
}

fn read_all(hfs: &HfsPlus, dev: &mut dyn BlockDevice, path: &str) -> fstool::Result<Vec<u8>> {
    let mut out = Vec::new();
    hfs.open_file_reader(dev, path)?.read_to_end(&mut out)?;
    Ok(out)
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn listing_shows_uncompressed_sizes() {
    let mut dev = MemoryBackend::from_bytes(image());
    let hfs = HfsPlus::open(&mut dev).unwrap();
    assert_eq!(hfs.volume_name(), "decmpfs");
    assert_eq!(hfs.total_bytes(), 4 << 20);

    let mut root: Vec<_> = hfs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.kind, e.size))
        // Linux keeps private directories in the root.
        .filter(|(name, ..)| !name.starts_with('\0') && !name.starts_with(".HFS+"))
        .collect();
    root.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        root,
        [
            ("link".to_string(), EntryKind::Symlink, 0),
            ("lzfse".to_string(), EntryKind::Dir, 0),
            ("lzvn".to_string(), EntryKind::Dir, 0),
            ("plain.txt".to_string(), EntryKind::Regular, 5000),
        ]
    );

    // Both directories list with the sizes the files read as, whether or
    // not this build can decode them: the size is in the decmpfs header.
    let mut want: Vec<_> = files()
        .into_iter()
        .map(|(name, data)| (name.to_string(), EntryKind::Regular, data.len() as u64))
        .collect();
    want.sort_by(|a, b| a.0.cmp(&b.0));
    for dir in ["/lzvn", "/lzfse"] {
        let mut got: Vec<_> = hfs
            .list_path(&mut dev, dir)
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.kind, e.size))
            .collect();
        got.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(got, want, "{dir}");
        for (name, _, size) in &want {
            let path = format!("{dir}/{name}");
            assert_eq!(hfs.file_size(&mut dev, &path).unwrap(), *size, "{path}");
        }
    }
}

#[test]
fn contents_match_the_source() {
    let mut dev = MemoryBackend::from_bytes(image());
    let hfs = HfsPlus::open(&mut dev).unwrap();
    for (dir, ..) in codecs() {
        for (name, data) in files() {
            let path = format!("/{dir}/{name}");
            let got = read_all(&hfs, &mut dev, &path).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(got.len(), data.len(), "{path}");
            assert!(got == data, "{path}: content differs");
        }
    }
    assert_eq!(read_all(&hfs, &mut dev, "/plain.txt").unwrap(), text(5000));
    assert_eq!(
        hfs.read_symlink_target_path(&mut dev, "/link").unwrap(),
        "plain.txt"
    );
}

/// The fixture really holds each on-disk form the test is named for.
#[test]
fn fixture_holds_every_stored_form() {
    let img = image();
    let mut dev = MemoryBackend::from_bytes(img.clone());
    let hfs = HfsPlus::open(&mut dev).unwrap();
    let mut header = |path: &str| {
        let x = hfs
            .get_xattr(&mut dev, path, "com.apple.decmpfs")
            .unwrap()
            .unwrap_or_else(|| panic!("{path}: no decmpfs attribute"));
        assert_eq!(&x[..4], b"fpmc", "{path}");
        let ctype = u32::from_le_bytes(x[4..8].try_into().unwrap());
        let size = u64::from_le_bytes(x[8..16].try_into().unwrap());
        (ctype, size, x[16..].to_vec())
    };
    for (dir, inline, rsrc) in [("lzvn", 7, 8), ("lzfse", 11, 12)] {
        for (name, data) in files() {
            let (ctype, size, payload) = header(&format!("/{dir}/{name}"));
            let in_fork = name.ends_with("_rsrc") || name.starts_with("rsrc_");
            assert_eq!(ctype, if in_fork { rsrc } else { inline }, "{dir}/{name}");
            assert_eq!(size, data.len() as u64, "{dir}/{name}");
            if in_fork || name == "empty_bare" {
                assert!(payload.is_empty(), "{dir}/{name}");
            }
        }
    }

    // Inline: stored behind the LZVN end-of-stream opcode, a real LZVN
    // stream, and LZFSE's stored / LZVN / compressed blocks.
    let raw = noise(300, 1);
    assert_eq!(header("/lzvn/inline_raw").2, [&[0x06][..], &raw].concat());
    assert_eq!(header("/lzvn/empty").2, [0x06]);
    let z = header("/lzvn/inline_text").2;
    assert!(z.len() < 200 && z.ends_with(&[0x06, 0, 0, 0, 0, 0, 0, 0]));
    let z = header("/lzfse/inline_raw").2;
    assert_eq!(z[..8], [&b"bvx-"[..], &300u32.to_le_bytes()].concat());
    assert_eq!(z[8..308], raw);
    assert_eq!(&z[308..], b"bvx$");
    assert_eq!(&header("/lzfse/inline_text").2[..4], b"bvxn");
    assert_eq!(&header("/lzfse/inline_big").2[..4], b"bvx2");

    // Resource fork: a full chunk and a one-byte chunk stored as they
    // are, in both forms, located by the bytes around them.
    let full = noise(CHUNK, 2);
    assert!(find(&img, &[&[0x06][..], &full].concat()));
    assert!(find(
        &img,
        &[&b"bvx-"[..], &(CHUNK as u32).to_le_bytes(), &full, b"bvx$"].concat()
    ));
    // rsrc_64k1: table of three offsets, the last chunk two bytes long
    // (LZVN) or a 13-byte `bvx-` stream (LZFSE).
    let last = *text(CHUNK + 1).last().unwrap();
    assert!(find(
        &img,
        &[
            &12u32.to_le_bytes()[..],
            &(12u32 + 3705).to_le_bytes(),
            &(12u32 + 3705 + 2).to_le_bytes()
        ]
        .concat()
    ));
    assert!(find(
        &img,
        &[&b"bvx-"[..], &1u32.to_le_bytes(), &[last], b"bvx$"].concat()
    ));
}

/// Reads through the seekable handle: ranges inside a chunk, across
/// chunk boundaries, ending exactly on one, and past the end.
#[test]
fn seekable_reads_cross_chunk_boundaries() {
    let mut dev = MemoryBackend::from_bytes(image());
    let mut hfs = HfsPlus::open(&mut dev).unwrap();
    for (dir, ..) in codecs() {
        for (name, data) in files() {
            let path = format!("/{dir}/{name}");
            let mut h = hfs.open_file_ro(&mut dev, Path::new(&path)).unwrap();
            assert_eq!(h.len(), data.len() as u64, "{path}");
            let len = data.len();
            let mut spans = vec![(0, 1), (0, len), (len.saturating_sub(1), 1), (len, 10)];
            for edge in [CHUNK, 2 * CHUNK, 3 * CHUNK] {
                if edge <= len {
                    spans.extend([
                        (edge - 5, 10),
                        (edge - 1, 1),
                        (edge, 1),
                        (edge - CHUNK, CHUNK),
                        (edge - CHUNK + 7, CHUNK),
                        (edge - 100, CHUNK + 200),
                    ]);
                }
            }
            // Backwards too: a chunk decoded earlier is decoded again.
            let rev: Vec<_> = spans.iter().rev().copied().collect();
            spans.extend(rev);
            for (off, want) in spans {
                let end = (off + want).min(len);
                let mut buf = vec![0xA5u8; want];
                h.seek(SeekFrom::Start(off as u64)).unwrap();
                let mut got = 0;
                while got < want {
                    match h.read(&mut buf[got..]).unwrap() {
                        0 => break,
                        n => got += n,
                    }
                }
                assert_eq!(got, end.saturating_sub(off), "{path} @{off}+{want}");
                assert!(
                    buf[..got] == data[off.min(len)..end],
                    "{path} @{off}+{want}"
                );
            }
            assert_eq!(h.seek(SeekFrom::End(0)).unwrap(), len as u64);
            assert_eq!(h.read(&mut [0u8; 8]).unwrap(), 0);
        }
    }
}

#[test]
fn attributes_of_compressed_files() {
    let mut dev = MemoryBackend::from_bytes(image());
    let mut hfs = HfsPlus::open(&mut dev).unwrap();
    let a = hfs
        .getattr(&mut dev, Path::new("/lzvn/rsrc_multi"))
        .unwrap();
    assert_eq!(a.kind, EntryKind::Regular);
    assert_eq!((a.mode, a.uid, a.gid, a.nlink), (0o640, 501, 20, 1));
    assert_eq!(a.size, 200_000);
    assert_eq!(a.blocks, 200_000u64.div_ceil(512));
    assert_eq!(a.mtime, 1_614_834_367); // 2021-03-04 05:06:07 UTC
    let listed = hfs.list_path(&mut dev, "/lzvn").unwrap();
    let entry = listed.iter().find(|e| e.name == "rsrc_multi").unwrap();
    assert_eq!(entry.inode, a.inode);

    let a = hfs
        .getattr(&mut dev, Path::new("/lzfse/inline_text"))
        .unwrap();
    assert_eq!((a.mode, a.uid, a.gid, a.size), (0o755, 501, 20, 700));
    assert_eq!(a.mtime, 1_614_834_367);
    for (dir, ..) in [("lzvn", 0, 0), ("lzfse", 0, 0)] {
        for (name, data) in files() {
            let path = format!("/{dir}/{name}");
            let a = hfs.getattr(&mut dev, Path::new(&path)).unwrap();
            assert_eq!(a.size, data.len() as u64, "{path}");
        }
    }

    // The attribute Linux stored beside decmpfs is listed; the resource
    // fork of a compressed file holds chunks, not resources, and is not.
    let x = hfs
        .list_xattrs(&mut dev, Path::new("/lzvn/rsrc_multi"))
        .unwrap();
    let note = x.iter().find(|p| p.name == "user.note").unwrap();
    assert_eq!(note.value, b"kept beside decmpfs");
    assert!(x.iter().all(|p| p.name != "com.apple.ResourceFork"));
    assert_eq!(
        hfs.resource_fork_size(&mut dev, "/lzvn/rsrc_multi")
            .unwrap(),
        None
    );
}

/// Without the `lzfse` feature the LZFSE files still list and stat;
/// reading one names the feature.
#[cfg(not(feature = "lzfse"))]
#[test]
fn lzfse_files_name_the_missing_feature() {
    let mut dev = MemoryBackend::from_bytes(image());
    let hfs = HfsPlus::open(&mut dev).unwrap();
    for name in ["inline_text", "inline_raw", "rsrc_one", "rsrc_multi"] {
        let err = read_all(&hfs, &mut dev, &format!("/lzfse/{name}")).unwrap_err();
        assert!(
            matches!(&err, fstool::Error::Unsupported(m) if m.contains("`lzfse`")),
            "{name}: {err}"
        );
    }
    // Nothing to decode in an empty file.
    for name in ["empty", "empty_bare", "empty_rsrc"] {
        assert!(
            read_all(&hfs, &mut dev, &format!("/lzfse/{name}"))
                .unwrap()
                .is_empty()
        );
    }
}

// ---- robustness -------------------------------------------------------

/// Open the volume and read everything reachable from it. Any outcome
/// but a panic, a hang or a runaway allocation is fine.
fn walk(bytes: Vec<u8>) {
    const MAX_READ: u64 = 1 << 20;
    let mut dev = MemoryBackend::from_bytes(bytes);
    let Ok(mut hfs) = HfsPlus::open(&mut dev) else {
        return;
    };
    let mut dirs = vec![(String::from("/"), 0u32)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = dirs.pop() {
        let Ok(entries) = hfs.list_path(&mut dev, &dir) else {
            continue;
        };
        for e in entries {
            seen += 1;
            if seen > 500 {
                return;
            }
            let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            let _ = hfs.getattr(&mut dev, Path::new(&path));
            let _ = hfs.list_xattrs(&mut dev, Path::new(&path));
            let _ = hfs.file_size(&mut dev, &path);
            match e.kind {
                EntryKind::Dir if depth < 4 => dirs.push((path, depth + 1)),
                EntryKind::Symlink => {
                    let _ = hfs.read_symlink_target_path(&mut dev, &path);
                }
                EntryKind::Regular => {
                    if let Ok(r) = hfs.open_file_reader(&mut dev, &path) {
                        let _ = std::io::copy(&mut r.take(MAX_READ), &mut std::io::sink());
                    }
                    if let Ok(mut h) = hfs.open_file_ro(&mut dev, Path::new(&path)) {
                        let len = h.len();
                        for pos in [len / 2, len.saturating_sub(3), CHUNK as u64 - 1] {
                            if h.seek(SeekFrom::Start(pos)).is_ok() {
                                let _ = h.read(&mut [0u8; 300]);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

struct Rng(u32);

impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
}

/// Offsets of every occurrence of `needle` in `hay`.
fn occurrences(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    (0..hay.len().saturating_sub(needle.len()))
        .filter(|&i| hay[i..].starts_with(needle))
        .collect()
}

#[test]
fn truncated_images_do_not_panic() {
    let img = image();
    let mut cuts = vec![
        0,
        1,
        511,
        1024,
        1026,
        1536,
        4096,
        img.len() - 1024,
        img.len() - 1,
    ];
    let mut rng = Rng(0x5eed_1234);
    for _ in 0..40 {
        cuts.push(rng.next() as usize % img.len());
    }
    for cut in cuts {
        walk(img[..cut].to_vec());
    }
}

#[test]
fn corrupted_decmpfs_headers_do_not_panic() {
    let img = image();
    let headers = occurrences(&img, b"fpmc");
    assert_eq!(headers.len(), 24);
    // Every byte of every header, plus the first payload bytes.
    for &at in &headers {
        for i in 0..20 {
            for v in [0xFF, img[at + i] ^ 0x01] {
                if v == img[at + i] {
                    continue;
                }
                let mut m = img.clone();
                m[at + i] = v;
                walk(m);
            }
        }
    }
    // Sizes no payload could reach, and every type number.
    for size in [
        1u64,
        65_536,
        65_537,
        1 << 32,
        1 << 40,
        u64::MAX / 2,
        u64::MAX,
    ] {
        let mut m = img.clone();
        for &at in &headers {
            m[at + 8..at + 16].copy_from_slice(&size.to_le_bytes());
        }
        walk(m);
    }
    for ctype in 0u32..16 {
        let mut m = img.clone();
        for &at in &headers {
            m[at + 4..at + 8].copy_from_slice(&ctype.to_le_bytes());
        }
        walk(m);
    }
}

#[test]
fn corrupted_chunk_tables_and_payloads_do_not_panic() {
    let img = image();
    // An offset table starts a fork (so an allocation block) with its own
    // length: 8, 12 or 20 bytes for one, two or four chunks.
    let mut tables = Vec::new();
    for first in [8u32, 12, 20] {
        for at in occurrences(&img, &first.to_le_bytes()) {
            let second = u32::from_le_bytes(img[at + 4..at + 8].try_into().unwrap());
            if at % 512 == 0 && second > first && second < 70_000 {
                tables.push((at, first as usize));
            }
        }
    }
    assert_eq!(tables.len(), 12);
    let mut rng = Rng(0xdec0_ded1);
    for &(at, len) in &tables {
        for i in 0..len {
            for v in [0x00, 0xFF, img[at + i] ^ 0x04] {
                let mut m = img.clone();
                m[at + i] = v;
                walk(m);
            }
        }
        // And the start of the first chunk's stream.
        for _ in 0..12 {
            let mut m = img.clone();
            let i = at + len + rng.next() as usize % 48;
            m[i] ^= 1 << (rng.next() % 8);
            walk(m);
        }
    }
}

#[test]
fn random_metadata_corruption_does_not_panic() {
    let img = image();
    // Blocks that hold anything at all: B-tree nodes, the volume header,
    // the compressed forks.
    let used: Vec<usize> = (0..img.len() / 512)
        .filter(|b| img[b * 512..(b + 1) * 512].iter().any(|&x| x != 0))
        .collect();
    let mut rng = Rng(0x0bad_cafe);
    for round in 0..300 {
        let mut m = img.clone();
        // One to four flips, clustered in one block on odd rounds.
        let block = used[rng.next() as usize % used.len()];
        for _ in 0..1 + rng.next() % 4 {
            let b = if round % 2 == 1 {
                block
            } else {
                used[rng.next() as usize % used.len()]
            };
            let i = b * 512 + rng.next() as usize % 512;
            m[i] = match rng.next() % 3 {
                0 => 0xFF,
                1 => 0,
                _ => m[i] ^ (1 << (rng.next() % 8)),
            };
        }
        walk(m);
    }
}
