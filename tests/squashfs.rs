#![cfg(all(feature = "squashfs", feature = "gzip"))]
//! SquashFS reader tests against images written by the real tools.
//!
//! Every `tests/squashfs_*.sqsh` fixture holds the same source tree,
//! described by `tests/squashfs_tree.manifest` (one line per entry: kind,
//! mode, uid, gid, mtime, rdev, hex path, and for files a recipe the test
//! regenerates the bytes from). `tests/squashfs_mkfixtures.sh` builds the
//! tree and every image inside a Debian container, as plain files — no
//! mounts. Each test opens one image and compares listings, attributes,
//! file bytes, symlink targets and xattrs with the manifest.
//!
//! Tools (see the script for the exact commands):
//!
//! | fixtures | tool |
//! |---|---|
//! | `v1_*` | mksquashfs 1.3r3 (`-le`, `-be`, `-check_data`, `-noI -noD`) |
//! | `v20_le`, `v20_be` | mksquashfs 2.0r2 |
//! | `v20_from22_be`, `v21_*` | mksquashfs 2.2-r2 (`-2.0` for the former), 2.1-r2 for `v21_nofrag` |
//! | `v30_*` | mksquashfs 3.0 |
//! | `v31_*` | mksquashfs 3.4 (3.1-r2 for `v30_tool31_le`) |
//! | `v4_*` | mksquashfs 4.7.5 (git 3bd46f8), one per compressor and option |
//! | `lzma_*` | vendor LZMA forks of 2.x / 3.x / 4.0 from firmware-mod-kit |
//!
//! LZMA framings the vendor images exercise (see `src/fs/squashfs/lzma.rs`):
//!
//! | framing | fixtures |
//! |---|---|
//! | standard 13-byte header | `v4_lzma`, `lzma_40_realtek`, `lzma_32_sqlzma`, `lzma_32_hg612`, `lzma_33_sqlzma`, `lzma_33_grml`, `lzma_34_nb4` (the sqlzma ones mix zlib and LZMA blocks) |
//! | properties + dictionary, no size | `lzma_40` |
//! | properties + dictionary, no size, no end marker (Broadcom `lzmalt`) | `lzma_20_nb4`, `lzma_32_rtn12`, `lzma_32_wnr1000`, `lzma_34_cisco` |
//! | DD-WRT (pb, lc, lp per block), magic `hsqt` | `lzma_30_dsl` |
//! | squashfs7z 9-byte header | `lzma_22_7z` |
//! | Linksys fixed properties, no header | `lzma_30_e2100` |
//!
//! The `7zip`-tagged framing and the lc/lp/pb search have no obtainable
//! generator; they are covered by unit tests in `lzma.rs` on streams made
//! by a minimal in-test encoder.
//!
//! The test file needs `gzip` (zlib is the compressor of most images);
//! tests of images using another compressor are gated on its feature.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use fstool::block::MemoryBackend;
use fstool::fs::squashfs::{self, Compression, CompressorOptions, Squashfs};
use fstool::fs::{EntryKind, Filesystem};

const MANIFEST: &str = include_str!("squashfs_tree.manifest");

// ---- the source tree ------------------------------------------------------

struct Ent {
    kind: EntryKind,
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: u32,
    rdev: u32,
    /// Path relative to the root, lossily decoded ("" for the root).
    path: String,
    /// File bytes, or the symlink target.
    data: Vec<u8>,
    /// Other paths that are hard links to the same file.
    links: u32,
}

struct Tree {
    ents: Vec<Ent>,
    /// path -> (name, value), sorted by name.
    xattrs: BTreeMap<String, Vec<(String, Vec<u8>)>>,
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Regenerate file bytes from a manifest recipe: `+`-joined parts
/// `text:N`, `rand:SEED:N`, `zero:N`, `lit:HEX` (same as `mktree.pl`).
fn generate(spec: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in spec.split('+') {
        let f: Vec<&str> = part.split(':').collect();
        match f[0] {
            "text" => {
                let n: usize = f[1].parse().unwrap();
                let start = out.len();
                let mut i = 0;
                while out.len() - start < n {
                    out.extend_from_slice(
                        format!("line {:02} of the squashfs fixture text\n", i % 16).as_bytes(),
                    );
                    i += 1;
                }
                out.truncate(start + n);
            }
            "rand" => {
                let mut x: u64 = f[1].parse().unwrap();
                for _ in 0..f[2].parse::<usize>().unwrap() {
                    x = (x * 1103515245 + 12345) & 0x7fff_ffff;
                    out.push((x >> 16) as u8);
                }
            }
            "zero" => out.resize(out.len() + f[1].parse::<usize>().unwrap(), 0),
            "lit" => out.extend(unhex(f[1])),
            other => panic!("bad recipe {other}"),
        }
    }
    out
}

fn tree() -> Tree {
    let mut ents: Vec<Ent> = Vec::new();
    let mut xattrs: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    let lossy = |hex: &str| String::from_utf8_lossy(&unhex(hex)).into_owned();
    for line in MANIFEST.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f[0] == "x" {
            xattrs
                .entry(lossy(f[1]))
                .or_default()
                .push((lossy(f[2]), unhex(f[3])));
            continue;
        }
        let path = lossy(f[6]);
        if f[0] == "h" {
            // Hard link: same inode as its target.
            let target = lossy(f[7]);
            let t = ents.iter_mut().find(|e| e.path == target).unwrap();
            t.links += 1;
            let copy = Ent {
                path,
                data: t.data.clone(),
                ..*t
            };
            ents.push(copy);
            continue;
        }
        let kind = match f[0] {
            "d" => EntryKind::Dir,
            "f" => EntryKind::Regular,
            "l" => EntryKind::Symlink,
            "c" => EntryKind::Char,
            "b" => EntryKind::Block,
            "p" => EntryKind::Fifo,
            "s" => EntryKind::Socket,
            other => panic!("bad kind {other}"),
        };
        ents.push(Ent {
            kind,
            mode: u16::from_str_radix(f[1], 8).unwrap(),
            uid: f[2].parse().unwrap(),
            gid: f[3].parse().unwrap(),
            mtime: f[4].parse().unwrap(),
            rdev: f[5].parse().unwrap(),
            path,
            data: match kind {
                EntryKind::Regular => generate(f[7]),
                EntryKind::Symlink => unhex(f[7]),
                _ => Vec::new(),
            },
            links: 1,
        });
    }
    // A hard link shares its target's link count.
    let counts: BTreeMap<Vec<u8>, u32> = ents
        .iter()
        .filter(|e| e.links > 1)
        .map(|e| (e.data.clone(), e.links))
        .collect();
    for e in &mut ents {
        if e.kind == EntryKind::Regular
            && let Some(&n) = counts.get(&e.data)
            && e.path.starts_with("links/hard")
        {
            e.links = n;
        }
    }
    for v in xattrs.values_mut() {
        v.sort();
    }
    Tree { ents, xattrs }
}

// ---- comparing an image with the tree -------------------------------------

#[derive(Clone)]
struct Spec {
    version: (u16, u16),
    big_endian: bool,
    compression: Compression,
    block_size: u32,
    /// Paths left out of the image (`-e`).
    exclude: &'static [&'static str],
    /// The image carries the tree's xattrs.
    xattrs: bool,
    /// Xattrs added by the image builder: (path, name, value).
    extra_xattrs: &'static [(&'static str, &'static str, &'static [u8])],
    /// The image has an inode lookup (export) table.
    export: bool,
}

const fn spec(major: u16, minor: u16, big_endian: bool, block_size: u32) -> Spec {
    Spec {
        version: (major, minor),
        big_endian,
        compression: Compression::Gzip,
        block_size,
        exclude: &[],
        xattrs: false,
        extra_xattrs: &[],
        export: false,
    }
}

const fn v4(compression: Compression, block_size: u32) -> Spec {
    Spec {
        compression,
        xattrs: true,
        export: true,
        ..spec(4, 0, false, block_size)
    }
}

fn read_all(fs: &mut Squashfs, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.read_file(dev, Path::new(path))
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn check(img: &[u8], spec: &Spec) {
    let tree = tree();
    let mut dev = MemoryBackend::from_bytes(img.to_vec());
    assert!(squashfs::probe(&mut dev).unwrap());
    let mut fs = Squashfs::open(&mut dev).unwrap();
    let sb = fs.superblock().clone();
    assert_eq!((sb.major, sb.minor), spec.version);
    assert_eq!(sb.big_endian, spec.big_endian);
    assert_eq!(fs.compression(), spec.compression);
    assert_eq!(sb.block_size, spec.block_size);
    let major = sb.major;

    // Walk the image through the trait's `list`.
    let mut seen: BTreeMap<String, (EntryKind, u32)> = BTreeMap::new();
    let mut stack = vec![String::new()];
    while let Some(dir) = stack.pop() {
        for e in fs.list(&mut dev, Path::new(&format!("/{dir}"))).unwrap() {
            assert!(e.name != "." && e.name != "..");
            let p = if dir.is_empty() {
                e.name.clone()
            } else {
                format!("{dir}/{}", e.name)
            };
            if e.kind == EntryKind::Dir {
                stack.push(p.clone());
            }
            assert!(
                seen.insert(p.clone(), (e.kind, e.inode)).is_none(),
                "dup {p}"
            );
        }
    }
    let wanted: Vec<&Ent> =
        tree.ents
            .iter()
            .filter(|e| {
                !spec.exclude.iter().any(|x| {
                    e.path == *x || e.path.strip_prefix(x).is_some_and(|r| r.starts_with('/'))
                })
            })
            .collect();
    let want_paths: BTreeSet<&str> = wanted
        .iter()
        .map(|e| e.path.as_str())
        .filter(|p| !p.is_empty())
        .collect();
    let seen_paths: BTreeSet<&str> = seen.keys().map(String::as_str).collect();
    assert_eq!(seen_paths, want_paths);
    assert!(seen.keys().any(|p| p.contains('\u{fffd}')), "lossy name");

    let mut inodes: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
    for e in &wanted {
        let p = format!("/{}", e.path);
        let path = Path::new(&p);
        let a = fs.getattr(&mut dev, path).unwrap();
        assert_eq!(a.kind, e.kind, "{p}");
        if let Some(&(kind, ino)) = seen.get(&e.path) {
            assert_eq!(kind, e.kind, "{p}");
            assert_eq!(ino, a.inode, "{p}");
        }
        assert_ne!(a.inode, 0, "{p}");
        inodes.entry(a.inode).or_default().push(&e.path);
        assert_eq!(a.mode, e.mode, "{p}");
        assert_eq!((a.uid, a.gid), (e.uid, e.gid), "{p}");
        // Before 3.0 only files and directories carry a time; everything
        // else reports the image's creation time.
        let timed = major >= 3 || matches!(e.kind, EntryKind::Regular | EntryKind::Dir);
        assert_eq!(a.mtime, if timed { e.mtime } else { sb.mkfs_time }, "{p}");
        assert_eq!((a.atime, a.ctime), (a.mtime, a.mtime));
        let subdirs = wanted
            .iter()
            .filter(|c| {
                c.kind == EntryKind::Dir
                    && !c.path.is_empty()
                    && c.path.rsplit_once('/').map_or("", |(d, _)| d) == e.path
            })
            .count() as u32;
        let nlink = match (major >= 3, e.kind) {
            (true, EntryKind::Dir) => 2 + subdirs,
            (true, _) => e.links,
            (false, EntryKind::Dir) => 2,
            (false, _) => 1,
        };
        assert_eq!(a.nlink, nlink, "{p}");
        assert_eq!(a.rdev, e.rdev, "{p}");
        match e.kind {
            EntryKind::Regular => {
                assert_eq!(a.size, e.data.len() as u64, "{p}");
                assert!(read_all(&mut fs, &mut dev, &p) == e.data, "{p}: stream");
                let mut h = fs.open_file_ro(&mut dev, path).unwrap();
                assert_eq!(h.len(), e.data.len() as u64);
                let mut whole = Vec::new();
                h.read_to_end(&mut whole).unwrap();
                assert!(whole == e.data, "{p}: handle");
                // Seeks: around every block boundary and the tail.
                let len = e.data.len();
                let bs = spec.block_size as usize;
                let mut offsets = vec![0, len / 2, len.saturating_sub(7), len];
                offsets.extend((1..=len / bs).flat_map(|b| [b * bs - 3, b * bs]));
                for off in offsets.into_iter().rev() {
                    let off = off.min(len);
                    h.seek(SeekFrom::Start(off as u64)).unwrap();
                    let mut buf = vec![0u8; 40.min(len - off)];
                    h.read_exact(&mut buf).unwrap();
                    assert!(buf == e.data[off..off + buf.len()], "{p} @ {off}");
                }
            }
            EntryKind::Symlink => {
                assert_eq!(a.size, e.data.len() as u64, "{p}");
                let t = Filesystem::read_symlink(&mut fs, &mut dev, path).unwrap();
                assert_eq!(t.to_str().unwrap().as_bytes(), e.data, "{p}");
            }
            _ => {}
        }
        let mut got: Vec<(String, Vec<u8>)> = fs
            .list_xattrs(&mut dev, path)
            .unwrap()
            .into_iter()
            .map(|x| (x.name, x.value))
            .collect();
        got.sort();
        let mut want: Vec<(String, Vec<u8>)> = if spec.xattrs {
            tree.xattrs.get(&e.path).cloned().unwrap_or_default()
        } else {
            Vec::new()
        };
        for (xp, name, value) in spec.extra_xattrs {
            if *xp == e.path {
                want.push((name.to_string(), value.to_vec()));
            }
        }
        want.sort();
        assert_eq!(got, want, "{p}: xattrs");
    }

    // Inode numbers: unique per inode; from 3.0 on hard links share one.
    for (ino, paths) in &inodes {
        if major >= 3 && paths.contains(&"links/hard1") {
            assert_eq!(paths, &["links/hard1", "links/hard2"], "inode {ino}");
        } else {
            assert_eq!(paths.len(), 1, "inode {ino} shared by {paths:?}");
        }
    }
    if major >= 3 {
        assert_eq!(sb.inode_count as usize, inodes.len());
    }

    // Export table: inode number -> inode reference.
    for (path, &(_, ino)) in &seen {
        let by_number = fs.inode_ref_by_number(&mut dev, ino).unwrap();
        if spec.export {
            let by_path = fs.resolve_ref(&mut dev, &format!("/{path}")).unwrap();
            assert_eq!(by_number, Some(by_path), "{path}");
        } else {
            assert_eq!(by_number, None);
        }
    }
    assert_eq!(fs.inode_ref_by_number(&mut dev, 0).unwrap(), None);
    assert_eq!(fs.inode_ref_by_number(&mut dev, u32::MAX).unwrap(), None);

    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(st.block_size, spec.block_size);
    assert_eq!(st.inodes, u64::from(sb.inode_count));
    assert_eq!((st.blocks_free, st.inodes_free), (0, 0));
    assert!(st.total_bytes() >= sb.bytes_used && sb.bytes_used <= img.len() as u64);

    // Missing paths and wrong kinds are errors, not panics.
    assert!(fs.getattr(&mut dev, Path::new("/nope")).is_err());
    assert!(fs.list(&mut dev, Path::new("/hello.txt")).is_err());
    assert!(fs.read_file(&mut dev, Path::new("/dir1")).is_err());
    assert!(Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/hello.txt")).is_err());
}

macro_rules! image {
    ($(#[$m:meta])* $name:ident, $spec:expr) => {
        $(#[$m])*
        #[test]
        fn $name() {
            check(
                include_bytes!(concat!("squashfs_", stringify!($name), ".sqsh")),
                &$spec,
            );
        }
    };
}

const BIG: &[&str] = &["big131k.bin"];

// ---- 1.x -------------------------------------------------------------------
image!(v1_le, spec(1, 0, false, 4096));
image!(v1_be, spec(1, 0, true, 4096));
image!(v1_32k_check, spec(1, 0, false, 32768));
image!(
    v1_noid,
    Spec {
        exclude: BIG,
        ..spec(1, 0, true, 8192)
    }
);

// ---- 2.0 / 2.1 -------------------------------------------------------------
image!(v20_le, spec(2, 0, false, 4096));
image!(v20_be, spec(2, 0, true, 4096));
image!(v20_from22_be, spec(2, 0, true, 8192));
image!(v21_le, spec(2, 1, false, 4096));
image!(v21_be, spec(2, 1, true, 4096));
image!(v21_nofrag, spec(2, 1, false, 4096));
image!(v21_always_64k, spec(2, 1, true, 65536));
image!(v21_nof_check, spec(2, 1, false, 4096));
image!(
    v21_nod,
    Spec {
        exclude: BIG,
        ..spec(2, 1, true, 4096)
    }
);

// ---- 3.0 / 3.1 -------------------------------------------------------------
image!(v30_le, spec(3, 0, false, 4096));
image!(v30_be, spec(3, 0, true, 4096));
image!(v30_nofrag_check, spec(3, 0, true, 4096));
image!(
    v31_le,
    Spec {
        export: true,
        ..spec(3, 1, false, 4096)
    }
);
image!(
    v31_be,
    Spec {
        export: true,
        ..spec(3, 1, true, 4096)
    }
);
image!(
    v31_nof,
    Spec {
        export: true,
        ..spec(3, 1, false, 4096)
    }
);
image!(
    v31_nod,
    Spec {
        export: true,
        exclude: BIG,
        ..spec(3, 1, true, 4096)
    }
);
image!(v30_noexports_be, spec(3, 0, true, 4096));
image!(
    v31_128k,
    Spec {
        export: true,
        ..spec(3, 1, false, 131072)
    }
);
image!(
    v31_1m_always,
    Spec {
        export: true,
        ..spec(3, 1, true, 1 << 20)
    }
);
image!(v30_tool31_le, spec(3, 0, false, 4096));

// ---- 4.0 -------------------------------------------------------------------
image!(v4_gzip, v4(Compression::Gzip, 4096));
image!(v4_gzip_opts, v4(Compression::Gzip, 4096));
image!(
    #[cfg(feature = "lzma")]
    v4_lzma,
    v4(Compression::Lzma, 4096)
);
image!(
    #[cfg(feature = "lzo")]
    v4_lzo,
    v4(Compression::Lzo, 4096)
);
image!(
    #[cfg(feature = "lzo")]
    v4_lzo_opts,
    v4(Compression::Lzo, 4096)
);
image!(
    #[cfg(feature = "xz")]
    v4_xz,
    v4(Compression::Xz, 4096)
);
image!(
    #[cfg(feature = "xz")]
    v4_xz_bcj,
    v4(Compression::Xz, 65536)
);
image!(
    #[cfg(feature = "lz4")]
    v4_lz4,
    v4(Compression::Lz4, 4096)
);
image!(
    #[cfg(feature = "lz4")]
    v4_lz4hc,
    v4(Compression::Lz4, 4096)
);
image!(
    #[cfg(feature = "zstd")]
    v4_zstd,
    v4(Compression::Zstd, 4096)
);
image!(
    v4_exports,
    Spec {
        export: true,
        extra_xattrs: &[
            ("links/sym", "trusted.sl", b"x"),
            ("dev/null", "security.test", b"yz"),
        ],
        ..v4(Compression::Gzip, 4096)
    }
);
image!(
    v4_uncompressed,
    Spec {
        exclude: BIG,
        ..v4(Compression::Gzip, 4096)
    }
);
image!(
    v4_nofrag_noxattr,
    Spec {
        xattrs: false,
        ..v4(Compression::Gzip, 4096)
    }
);
image!(v4_128k, v4(Compression::Gzip, 131072));
image!(
    #[cfg(feature = "zstd")]
    v4_1m_always,
    v4(Compression::Zstd, 1 << 20)
);

// ---- compressor options ---------------------------------------------------

fn options(img: &[u8]) -> Option<CompressorOptions> {
    let mut dev = MemoryBackend::from_bytes(img.to_vec());
    let fs = Squashfs::open(&mut dev).unwrap();
    fs.compressor_options(&mut dev).unwrap()
}

#[test]
fn compressor_options_block() {
    // Defaults are not stored.
    assert_eq!(options(include_bytes!("squashfs_v4_gzip.sqsh")), None);
    assert_eq!(options(include_bytes!("squashfs_v31_le.sqsh")), None);
    // -Xcompression-level 3 -Xwindow-size 10 -Xstrategy default,filtered
    assert_eq!(
        options(include_bytes!("squashfs_v4_gzip_opts.sqsh")),
        Some(CompressorOptions::Gzip {
            level: 3,
            window_size: 10,
            strategies: 0b11,
        })
    );
    // -Xalgorithm lzo1x_1
    assert_eq!(
        options(include_bytes!("squashfs_v4_lzo_opts.sqsh")),
        Some(CompressorOptions::Lzo {
            algorithm: 0,
            level: 0,
        })
    );
    // -Xbcj x86,arm -Xdict-size 50% of a 64 KiB block
    assert_eq!(
        options(include_bytes!("squashfs_v4_xz_bcj.sqsh")),
        Some(CompressorOptions::Xz {
            dictionary_size: 32768,
            filters: 0b1001,
        })
    );
    // LZ4 always stores its options; -Xhc sets the flag.
    assert_eq!(
        options(include_bytes!("squashfs_v4_lz4.sqsh")),
        Some(CompressorOptions::Lz4 {
            version: 1,
            high_compression: false,
        })
    );
    assert_eq!(
        options(include_bytes!("squashfs_v4_lz4hc.sqsh")),
        Some(CompressorOptions::Lz4 {
            version: 1,
            high_compression: true,
        })
    );
    // -Xcompression-level 19
    assert_eq!(
        options(include_bytes!("squashfs_v4_zstd.sqsh")),
        Some(CompressorOptions::Zstd { level: 19 })
    );
}

// ---- detection --------------------------------------------------------------

#[test]
fn probe_rejects_foreign_data() {
    for bytes in [
        vec![],
        vec![0; 3],
        vec![0; 4096],
        b"sqsh".to_vec(),
        // A big-endian or fork magic with an impossible version.
        {
            let mut v = include_bytes!("squashfs_v31_be.sqsh")[..200].to_vec();
            v[28..30].copy_from_slice(&[9, 9]);
            v
        },
        {
            let mut v = include_bytes!("squashfs_v4_gzip.sqsh")[..200].to_vec();
            v[..4].copy_from_slice(b"shsq");
            v[28..30].copy_from_slice(&[0, 0]);
            v
        },
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes.clone());
        assert!(!squashfs::probe(&mut dev).unwrap(), "{bytes:?}");
        assert!(Squashfs::open(&mut dev).is_err());
    }
}

// ---- robustness -------------------------------------------------------------

/// Exercise every read path; any outcome but a panic or hang is fine.
fn walk(
    fs: &mut Squashfs,
    dev: &mut MemoryBackend,
    path: &str,
    depth: u32,
    budget: &mut (u32, usize),
) {
    let p = Path::new(path);
    let _ = fs.getattr(dev, p);
    let _ = fs.list_xattrs(dev, p);
    let Ok(entries) = fs.list(dev, p) else {
        return;
    };
    for e in entries {
        if budget.0 == 0 {
            return;
        }
        budget.0 -= 1;
        let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
        let c = Path::new(&child);
        let _ = fs.inode_ref_by_number(dev, e.inode);
        match e.kind {
            EntryKind::Dir if depth < 6 => walk(fs, dev, &child, depth + 1, budget),
            EntryKind::Regular => {
                let _ = fs.getattr(dev, c);
                if let Ok(mut r) = fs.read_file(dev, c) {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = r.read(&mut buf) {
                        budget.1 = budget.1.saturating_sub(n);
                        if n == 0 || budget.1 == 0 {
                            break;
                        }
                    }
                }
                if let Ok(mut h) = fs.open_file_ro(dev, c) {
                    let len = h.len();
                    let _ = h.seek(SeekFrom::Start(len / 2));
                    let mut buf = [0u8; 256];
                    let _ = h.read(&mut buf);
                }
            }
            EntryKind::Symlink => {
                let _ = Filesystem::read_symlink(fs, dev, c);
            }
            _ => {
                let _ = fs.getattr(dev, c);
                let _ = fs.list_xattrs(dev, c);
            }
        }
    }
}

fn exercise(bytes: Vec<u8>) {
    let mut dev = MemoryBackend::from_bytes(bytes);
    let _ = squashfs::probe(&mut dev);
    let Ok(mut fs) = Squashfs::open(&mut dev) else {
        return;
    };
    let _ = fs.compressor_options(&mut dev);
    let _ = fs.statfs(&mut dev);
    // Entries visited and file bytes read per damaged image.
    let mut budget = (48, 64 << 10);
    walk(&mut fs, &mut dev, "/", 0, &mut budget);
}

/// Truncate `img` at many points and flip bytes across its superblock and
/// metadata tables.
fn torture(img: &[u8]) {
    let meta_start = {
        let mut dev = MemoryBackend::from_bytes(img.to_vec());
        let fs = Squashfs::open(&mut dev).unwrap();
        (fs.superblock().inode_table_start as usize).min(img.len())
    };
    for cut in (0..128)
        .step_by(4)
        .chain((128..img.len()).step_by(img.len() / 16 + 1))
    {
        exercise(img[..cut.min(img.len())].to_vec());
    }
    let positions =
        (0..120).chain((meta_start..img.len()).step_by((img.len() - meta_start) / 60 + 1));
    for (i, pos) in positions.enumerate() {
        if pos >= img.len() {
            continue;
        }
        let mut m = img.to_vec();
        m[pos] ^= [0xFF, 0x01, 0x80, 0x10][i % 4];
        exercise(m);
    }
    // The data area too, sparsely: block headers of every compressor.
    for pos in (128..meta_start).step_by(meta_start / 12 + 1) {
        let mut m = img.to_vec();
        m[pos] ^= 0x55;
        exercise(m);
    }
}

macro_rules! torture {
    ($(#[$m:meta])* $name:ident, $file:ident) => {
        $(#[$m])*
        #[test]
        fn $name() {
            torture(include_bytes!(concat!("squashfs_", stringify!($file), ".sqsh")));
        }
    };
}

torture!(damaged_v1_le, v1_le);
torture!(damaged_v1_be_stored, v1_noid);
torture!(damaged_v20_be, v20_be);
torture!(damaged_v21_le, v21_le);
torture!(damaged_v21_check, v21_nof_check);
torture!(damaged_v30_be, v30_be);
torture!(damaged_v31_le, v31_le);
torture!(damaged_v4_gzip, v4_exports);
torture!(damaged_v4_stored, v4_uncompressed);
torture!(
    #[cfg(feature = "lzma")]
    damaged_v4_lzma,
    v4_lzma
);
torture!(
    #[cfg(feature = "xz")]
    damaged_v4_xz,
    v4_xz
);
torture!(
    #[cfg(feature = "lz4")]
    damaged_v4_lz4,
    v4_lz4
);
torture!(
    #[cfg(feature = "lzo")]
    damaged_v4_lzo,
    v4_lzo
);
torture!(
    #[cfg(feature = "zstd")]
    damaged_v4_zstd,
    v4_zstd
);

// ---- vendor LZMA forks ------------------------------------------------------

#[cfg(feature = "lzma")]
mod lzma {
    use super::*;

    /// These images leave out the two largest entries of the tree.
    const SMALL: &[&str] = &["big131k.bin", "many"];

    const fn vendor(major: u16, minor: u16) -> Spec {
        Spec {
            compression: Compression::Lzma,
            exclude: SMALL,
            export: major == 3 && minor == 1,
            ..spec(major, minor, false, 4096)
        }
    }

    image!(lzma_30_dsl, vendor(3, 0));
    image!(lzma_20_nb4, vendor(2, 0));
    image!(lzma_22_7z, vendor(2, 1));
    image!(lzma_30_e2100, vendor(3, 0));
    image!(lzma_32_sqlzma, vendor(3, 0));
    image!(lzma_32_hg612, vendor(3, 0));
    image!(lzma_32_rtn12, vendor(3, 0));
    image!(lzma_32_wnr1000, vendor(3, 0));
    image!(lzma_33_sqlzma, vendor(3, 1));
    image!(lzma_33_grml, vendor(3, 1));
    image!(lzma_34_cisco, vendor(3, 1));
    image!(lzma_34_nb4, vendor(3, 1));
    image!(
        lzma_40,
        Spec {
            export: true,
            ..vendor(4, 0)
        }
    );
    image!(
        lzma_40_realtek,
        Spec {
            export: true,
            ..vendor(4, 0)
        }
    );
}

// ---- codec features ---------------------------------------------------------

/// A block whose compressor is not compiled in is `Unsupported` and names
/// the feature; the image still opens and stats.
#[cfg(not(feature = "zstd"))]
#[test]
fn disabled_codec_is_unsupported() {
    let mut dev = MemoryBackend::from_bytes(include_bytes!("squashfs_v4_zstd.sqsh").to_vec());
    let fs = Squashfs::open(&mut dev).unwrap();
    assert_eq!(fs.compression(), Compression::Zstd);
    let err = fs.list_path(&mut dev, "/").err().unwrap();
    assert!(matches!(err, fstool::Error::Unsupported(_)), "{err}");
    assert!(err.to_string().contains("zstd"), "{err}");
}
