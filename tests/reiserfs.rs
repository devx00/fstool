//! ReiserFS v3 read tests against kernel-written volumes.
//!
//! Fixtures come from `tests/reiserfs_mkfixtures.sh`, run in a privileged
//! `ubuntu:24.04` container: `mkreiserfs` 3.6.27 (reiserfsprogs), the
//! volumes populated through the Linux 6.8.0-100-generic (aarch64)
//! `reiserfs.ko` from `linux-modules-extra`, `zstd -19` for the committed
//! files. Each `reiserfs_<name>.manifest.zst` lists what the kernel
//! reported for every path of `reiserfs_<name>.img.zst` (lstat fields,
//! FNV-1a of file contents, link targets, extended attributes, statfs).
//!
//! - `v36`: `mkreiserfs --format 3.6 -b 4096 -s 513 -h r5 -l fstool-36 -u
//!   01234567-...` (`ReIsEr3Fs`: non-default journal size). Tails, holes, a
//!   file with data beyond 4 GiB, 2143 files in one directory, symlinks,
//!   devices, hard links, extended attributes.
//! - `v35`: `mkreiserfs --format 3.5 -h tea` (`ReIsErFs`, 4 KiB blocks).
//!   The kernel refuses directory items shorter than 24 bytes per entry,
//!   which format 3.5 produces for every new directory, so the script pads
//!   the two names of the mkreiserfs root item (the only bytes not written
//!   by a reference tool) and keeps everything in the root directory. The
//!   kernel has no extended attributes on format 3.5.
//! - `rupasov`: `mkreiserfs --format 3.6 -b 1024 -h rupasov`
//!   (`ReIsEr2Fs`, standard journal), a tall tree.
//! - `dirty`: `--format 3.6 -b 4096 -s 513`, copied while mounted right
//!   after an fsync, so its newest changes exist only in the journal.
//! - `extjournal` + `extjournal_dev`: `--format 3.5 -s 513 -j <loop>`,
//!   journal on a second device, also copied dirty.
//! - `bs512`, `bs8192`: `--format 3.6 -b 512|8192 -s 513`, mkreiserfs
//!   output only (the kernel cannot mount 8 KiB blocks and hit a BUG with
//!   512-byte ones), so just the root directory.
//!
//! Hand-derived in the tests: the superblock at byte 8192 (the `v35`
//! superblock moved there; no obtainable tool writes that layout).

#![cfg(all(feature = "reiserfs", feature = "zstd"))]

use fstool::block::{BlockDevice, MemoryBackend};
use fstool::compression::{Algo, decompress};
use fstool::fs::reiserfs::{self, Format, NameHash, Options, Reiserfs};
use fstool::fs::{EntryKind, Filesystem};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(format!("reiserfs_{name}.zst"));
    let packed = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    decompress(Algo::Zstd, &packed, 64 << 20).expect("fixture decompresses")
}

/// Each fixture, decompressed once.
fn cached(name: &'static str) -> Arc<Vec<u8>> {
    static CACHE: Mutex<BTreeMap<&'static str, Arc<Vec<u8>>>> = Mutex::new(BTreeMap::new());
    let mut map = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(name)
        .or_insert_with(|| Arc::new(fixture(name)))
        .clone()
}

fn mem(name: &'static str) -> MemoryBackend {
    MemoryBackend::from_bytes(cached(name).to_vec())
}

fn open(name: &'static str) -> (Reiserfs, MemoryBackend) {
    let mut dev = mem(name);
    assert!(reiserfs::probe(&mut dev).unwrap(), "{name}");
    (Reiserfs::open(&mut dev).unwrap(), dev)
}

/// Mirror of `text()` in the fixture script.
fn text(seed: u32, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 64);
    let mut i = 0;
    while out.len() < n {
        out.extend_from_slice(
            format!("{i:08}:{seed}:the quick brown fox jumps over the lazy dog\n").as_bytes(),
        );
        i += 1;
    }
    out.truncate(n);
    out
}

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// One manifest line: what the kernel reported for a path.
struct Record {
    path: Vec<u8>,
    kind: EntryKind,
    mode: u16,
    uid: u32,
    gid: u32,
    nlink: u32,
    size: u64,
    blocks: u64,
    atime: u32,
    mtime: u32,
    ctime: u32,
    rdev: u32,
    inode: u32,
    digest: Option<u64>,
    target: Vec<u8>,
    xattrs: Vec<(String, Vec<u8>)>,
}

struct Manifest {
    records: Vec<Record>,
    /// Block size, blocks, free blocks, longest name.
    statfs: [u64; 4],
}

fn manifest(name: &'static str) -> Manifest {
    let raw = cached(name);
    let mut records = Vec::new();
    let mut statfs = [0; 4];
    for line in std::str::from_utf8(&raw).unwrap().lines() {
        let f: Vec<&str> = line.split(' ').collect();
        if f[0] == "statfs" {
            for (slot, v) in statfs.iter_mut().zip(&f[1..]) {
                *slot = v.parse().unwrap();
            }
            continue;
        }
        let kind = match f[1] {
            "d" => EntryKind::Dir,
            "f" => EntryKind::Regular,
            "l" => EntryKind::Symlink,
            "c" => EntryKind::Char,
            "b" => EntryKind::Block,
            "p" => EntryKind::Fifo,
            _ => EntryKind::Socket,
        };
        let xattrs = match f[15] {
            "-" => Vec::new(),
            list => list
                .split(',')
                .map(|pair| {
                    let (n, v) = pair.split_once(':').unwrap();
                    (String::from_utf8(unhex(n)).unwrap(), unhex(v))
                })
                .collect(),
        };
        records.push(Record {
            path: unhex(f[0]),
            kind,
            mode: u16::from_str_radix(f[2], 8).unwrap(),
            uid: f[3].parse().unwrap(),
            gid: f[4].parse().unwrap(),
            nlink: f[5].parse().unwrap(),
            size: f[6].parse().unwrap(),
            blocks: f[7].parse().unwrap(),
            atime: f[8].parse().unwrap(),
            mtime: f[9].parse().unwrap(),
            ctime: f[10].parse().unwrap(),
            rdev: f[11].parse().unwrap(),
            inode: f[12].parse().unwrap(),
            digest: (f[13] != "-").then(|| u64::from_str_radix(f[13], 16).unwrap()),
            target: unhex(f[14]),
            xattrs,
        });
    }
    Manifest { records, statfs }
}

fn read_all(fs: &mut Reiserfs, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut r = fs.open_file_ro(dev, Path::new(path)).unwrap();
    r.read_to_end(&mut out).unwrap();
    assert_eq!(out.len() as u64, r.len(), "{path}");
    out
}

fn read_range(
    fs: &mut Reiserfs,
    dev: &mut MemoryBackend,
    path: &str,
    at: u64,
    n: usize,
) -> Vec<u8> {
    let mut r = fs.open_file_ro(dev, Path::new(path)).unwrap();
    r.seek(SeekFrom::Start(at)).unwrap();
    let mut out = vec![0; n];
    r.read_exact(&mut out).unwrap();
    out
}

/// A directory entry: name, kind, inode, listed size.
type Child = (String, EntryKind, u32, u64);

/// Compare everything the reader reports with the kernel's view. Returns
/// the number of paths checked. `blocks` is compared when the volume was
/// unmounted cleanly after the manifest was taken.
/// `lost` names paths whose attributes the image does not hold.
fn check(
    fs: &mut Reiserfs,
    dev: &mut MemoryBackend,
    m: &Manifest,
    blocks: bool,
    lost: &[&str],
) -> usize {
    // Children per directory, as the lossy names the reader lists.
    let mut children: BTreeMap<Vec<u8>, Vec<Child>> = BTreeMap::new();
    for r in &m.records {
        if r.path.is_empty() {
            continue;
        }
        let cut = r.path.iter().rposition(|&b| b == b'/');
        let (parent, name) = match cut {
            Some(i) => (&r.path[..i], &r.path[i + 1..]),
            None => (&r.path[..0], &r.path[..]),
        };
        let size = if r.kind == EntryKind::Regular {
            r.size
        } else {
            0
        };
        children.entry(parent.to_vec()).or_default().push((
            String::from_utf8_lossy(name).into_owned(),
            r.kind,
            r.inode,
            size,
        ));
    }
    let mut checked = 0;
    for r in &m.records {
        // Paths that are not UTF-8 are listed (lossily) but cannot be
        // addressed through the string API.
        let Ok(path) = std::str::from_utf8(&r.path) else {
            continue;
        };
        let p = Path::new(path);
        let a = fs.getattr(dev, p).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(a.kind, r.kind, "{path}");
        assert_eq!(a.mode, r.mode, "{path} mode");
        assert_eq!((a.uid, a.gid), (r.uid, r.gid), "{path} owner");
        assert_eq!(a.nlink, r.nlink, "{path} nlink");
        assert_eq!(a.size, r.size, "{path} size");
        assert_eq!(
            (a.atime, a.mtime, a.ctime),
            (r.atime, r.mtime, r.ctime),
            "{path} times"
        );
        assert_eq!(a.rdev, r.rdev, "{path} rdev");
        assert_eq!(a.inode, r.inode, "{path} inode");
        if blocks {
            assert_eq!(a.blocks, r.blocks, "{path} blocks");
        }
        match r.kind {
            EntryKind::Regular => {
                if let Some(want) = r.digest {
                    let data = read_all(fs, dev, path);
                    assert_eq!(data.len() as u64, r.size, "{path}");
                    assert_eq!(fnv(&data), want, "{path} content");
                }
            }
            EntryKind::Symlink => {
                let target = fs.read_symlink(dev, path).unwrap();
                assert_eq!(target.as_bytes(), r.target, "{path}");
            }
            EntryKind::Dir => {
                let mut want = children.get(&r.path).cloned().unwrap_or_default();
                want.sort_by(|a, b| (&a.0, a.2).cmp(&(&b.0, b.2)));
                let mut got: Vec<_> = fs
                    .list(dev, p)
                    .unwrap()
                    .into_iter()
                    .map(|e| (e.name, e.kind, e.inode, e.size))
                    .collect();
                got.sort_by(|a, b| (&a.0, a.2).cmp(&(&b.0, b.2)));
                assert_eq!(got, want, "listing of {path:?}");
            }
            _ => {}
        }
        let mut got: Vec<_> = fs
            .list_xattrs(dev, p)
            .unwrap()
            .into_iter()
            .map(|x| (x.name, x.value))
            .collect();
        got.sort();
        if lost.contains(&path) {
            assert!(got.is_empty(), "{path} xattrs");
        } else {
            assert_eq!(got, r.xattrs, "{path} xattrs");
        }
        checked += 1;
    }
    let s = fs.statfs(dev).unwrap();
    assert_eq!(
        [
            u64::from(s.block_size),
            s.blocks,
            s.blocks_free,
            u64::from(s.name_max)
        ],
        m.statfs
    );
    checked
}

// ---------------------------------------------------------------------
// Format 3.6
// ---------------------------------------------------------------------

#[test]
fn v36_matches_the_kernel() {
    let (mut fs, mut dev) = open("v36.img");
    assert_eq!(fs.format(), Format::V3_6);
    assert_eq!(fs.block_size(), 4096);
    assert_eq!(fs.name_hash(), NameHash::R5);
    assert_eq!(fs.label(), "fstool-36");
    assert_eq!(
        fs.uuid(),
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef
        ]
    );
    assert!(fs.has_custom_journal() && !fs.journal_is_external());
    assert!(fs.is_clean());
    assert_eq!(fs.superblock_offset(), 65536);
    assert_eq!(fs.replayed_transactions(), 0);
    // 2143 entries and a megabyte of block pointers: internal levels.
    assert!(fs.tree_height() >= 3, "height {}", fs.tree_height());
    let m = manifest("v36.manifest");
    assert!(check(&mut fs, &mut dev, &m, true, &[]) > 2100);
}

#[test]
fn v36_tails_and_block_boundaries() {
    let (mut fs, mut dev) = open("v36.img");
    for n in [
        0usize, 1, 100, 511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 12345, 16401, 70000,
    ] {
        let path = format!("files/f{n}");
        assert_eq!(
            read_all(&mut fs, &mut dev, &path),
            text(n as u32, n),
            "{path}"
        );
    }
    // Random access across the tail / indirect boundary.
    let want = text(16401, 16401);
    for (at, n) in [(0, 1), (4095, 2), (8190, 5000), (16380, 21), (16400, 1)] {
        assert_eq!(
            read_range(&mut fs, &mut dev, "files/f16401", at, n),
            want[at as usize..at as usize + n]
        );
    }
    let mut r = fs.open_file_ro(&mut dev, Path::new("files/f100")).unwrap();
    assert_eq!(r.seek(SeekFrom::End(-3)).unwrap(), 97);
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, text(100, 100)[97..]);
    assert_eq!(r.seek(SeekFrom::Start(5000)).unwrap(), 5000);
    assert_eq!(r.read(&mut [0; 8]).unwrap(), 0);
    assert!(r.seek(SeekFrom::Current(-6000)).is_err());
}

#[test]
fn v36_holes() {
    let (mut fs, mut dev) = open("v36.img");
    let size = (3 << 20) + 123;
    let data = read_all(&mut fs, &mut dev, "holes.bin");
    assert_eq!(data.len(), size);
    let mut want = vec![0; size];
    want[..5000].copy_from_slice(&text(7, 5000));
    want[(1 << 20) + 3..(1 << 20) + 7003].copy_from_slice(&text(8, 7000));
    assert!(data == want, "holes.bin content");
    let lead = read_all(&mut fs, &mut dev, "lead_hole.bin");
    assert!(lead[..200_000].iter().all(|&b| b == 0));
    assert_eq!(lead[200_000..], text(5, 300));
}

#[test]
fn v36_offsets_beyond_4_gib() {
    let (mut fs, mut dev) = open("v36.img");
    let size = (1u64 << 32) + (1 << 20);
    let a = fs.getattr(&mut dev, Path::new("huge.bin")).unwrap();
    assert_eq!(a.size, size);
    let at = (1u64 << 32) + 4096 * 3 + 5;
    assert_eq!(read_range(&mut fs, &mut dev, "huge.bin", 0, 5), b"start");
    assert!(
        read_range(&mut fs, &mut dev, "huge.bin", 5, 1 << 16)
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(
        read_range(&mut fs, &mut dev, "huge.bin", at, 5000),
        text(9, 5000)
    );
    // Across the 32-bit boundary and on both sides of the data.
    let mut want = vec![0; 20000];
    want[12301..17301].copy_from_slice(&text(9, 5000));
    let got = read_range(
        &mut fs,
        &mut dev,
        "huge.bin",
        u64::from(u32::MAX) - 7,
        20000,
    );
    assert!(got == want);
    let end = read_range(&mut fs, &mut dev, "huge.bin", size - 4096, 4096);
    assert!(end.iter().all(|&b| b == 0));
    let mut r = fs.open_file_ro(&mut dev, Path::new("huge.bin")).unwrap();
    assert_eq!(r.len(), size);
    r.seek(SeekFrom::End(-1)).unwrap();
    assert_eq!(r.read(&mut [0; 16]).unwrap(), 1);
}

#[test]
fn v36_names_links_and_devices() {
    let (mut fs, mut dev) = open("v36.img");
    let mut root: Vec<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    root.sort();
    assert_eq!(
        root,
        [
            "a",
            "big",
            "d1",
            "dev",
            "files",
            "hardlink2",
            "holes.bin",
            "huge.bin",
            "lead_hole.bin",
            "meta",
            "names",
            "sl_1000",
            "sl_3000",
            "sl_long",
            "sl_short"
        ]
    );
    // The attribute store is not a path.
    assert!(fs.getattr(&mut dev, Path::new(".reiserfs_priv")).is_err());
    assert!(fs.list_path(&mut dev, ".reiserfs_priv/xattrs").is_err());
    assert!(fs.list_path(&mut dev, "files/f100").is_err());
    assert!(fs.list_path(&mut dev, "nope").is_err());
    assert!(fs.open_file_reader(&mut dev, "files").is_err());
    assert!(fs.read_symlink(&mut dev, "files/f1").is_err());

    let names: Vec<String> = fs
        .list_path(&mut dev, "names")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    let long = "L".repeat(255);
    assert!(names.contains(&long));
    assert!(names.contains(&"x".to_string()));
    assert!(names.contains(&"bad-\u{fffd}\u{fffd}-name".to_string()));
    assert_eq!(
        read_all(&mut fs, &mut dev, &format!("names/{long}")),
        b"longest name\n"
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "names/ünïcödé-ファイル.txt"),
        b"unicode\n"
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/a/./b/../b/c//d/e/f/leaf.txt"),
        b"deep\n"
    );
    assert_eq!(read_all(&mut fs, &mut dev, "../a/../files/f1"), b"0");

    assert_eq!(fs.read_symlink(&mut dev, "sl_short").unwrap(), "files/f100");
    assert_eq!(
        fs.read_symlink(&mut dev, "sl_long").unwrap(),
        "../".repeat(60) + "target"
    );
    assert_eq!(
        fs.read_symlink(&mut dev, "sl_1000").unwrap(),
        "p".repeat(1000)
    );

    assert_eq!(
        fs.read_symlink(&mut dev, "sl_3000").unwrap(),
        "q".repeat(3000)
    );

    let a = fs.getattr(&mut dev, Path::new("files/f100")).unwrap();
    let b = fs.getattr(&mut dev, Path::new("d1/hardlink")).unwrap();
    let c = fs.getattr(&mut dev, Path::new("hardlink2")).unwrap();
    assert_eq!((a.inode, a.nlink), (b.inode, 3));
    assert_eq!(a.inode, c.inode);

    let chr = fs.getattr(&mut dev, Path::new("dev/c")).unwrap();
    assert_eq!(
        (chr.kind, chr.mode, chr.rdev),
        (EntryKind::Char, 0o640, (4 << 8) | 65)
    );
    let blk = fs.getattr(&mut dev, Path::new("dev/b")).unwrap();
    assert_eq!((blk.kind, blk.rdev), (EntryKind::Block, (8 << 8) | 1));
    let big = fs.getattr(&mut dev, Path::new("dev/cbig")).unwrap();
    assert_eq!(big.rdev, (300 << 8) | 1 | (0x200 << 12));
    let fifo = fs.getattr(&mut dev, Path::new("dev/fifo")).unwrap();
    assert_eq!(fifo.kind, EntryKind::Fifo);
    let sock = fs.getattr(&mut dev, Path::new("dev/sock")).unwrap();
    assert_eq!(sock.kind, EntryKind::Socket);

    let owned = fs.getattr(&mut dev, Path::new("meta/owned")).unwrap();
    assert_eq!((owned.uid, owned.gid, owned.mode), (1000, 2000, 0o4751));
    assert_eq!((owned.atime, owned.mtime), (1_000_000_000, 1_234_567_890));
    let wide = fs.getattr(&mut dev, Path::new("meta/wide_ids")).unwrap();
    assert_eq!((wide.uid, wide.gid), (70000, 80000));
    let sticky = fs.getattr(&mut dev, Path::new("meta/sticky")).unwrap();
    assert_eq!((sticky.kind, sticky.mode), (EntryKind::Dir, 0o1777));
}

#[test]
fn v36_xattrs() {
    let (mut fs, mut dev) = open("v36.img");
    let mut x = fs.xattrs(&mut dev, "files/f100").unwrap();
    x.sort_by(|a, b| a.name.cmp(&b.name));
    let got: Vec<(&str, &[u8])> = x.iter().map(|p| (p.name.as_str(), &p.value[..])).collect();
    let big = text(11, 5000);
    assert_eq!(
        got,
        [
            ("security.sel", &b"ctx"[..]),
            ("trusted.t", &[0, 1, 0xff][..]),
            ("user.big", &big[..]),
            ("user.empty", &[][..]),
            ("user.small", &b"v"[..]),
        ]
    );
    // Hard links share them; a directory and a symlink have their own.
    assert_eq!(fs.xattrs(&mut dev, "hardlink2").unwrap().len(), 5);
    let one = |fs: &mut Reiserfs, dev: &mut MemoryBackend, path: &str| {
        let x = fs.xattrs(dev, path).unwrap();
        assert_eq!(x.len(), 1, "{path}");
        (x[0].name.clone(), x[0].value.clone())
    };
    assert_eq!(
        one(&mut fs, &mut dev, "meta"),
        ("user.dir".into(), b"dirval".to_vec())
    );
    assert_eq!(
        one(&mut fs, &mut dev, "sl_short"),
        ("trusted.link".into(), b"L".to_vec())
    );
    // The kernel names a device node's attribute directory after a
    // generation number that only exists in memory, so the attribute it
    // accepted (`trusted.dev`) was already gone for the kernel itself
    // after the remount; the manifest and the reader agree on none.
    assert!(fs.xattrs(&mut dev, "dev/c").unwrap().is_empty());
    assert!(fs.xattrs(&mut dev, "files/f1").unwrap().is_empty());
    assert!(fs.xattrs(&mut dev, "/").unwrap().is_empty());
    assert!(fs.xattrs(&mut dev, "missing").is_err());
}

// ---------------------------------------------------------------------
// Format 3.5, the other hashes, block sizes
// ---------------------------------------------------------------------

const FLAT: &str = "flat-format-3.5-volume-";

#[test]
fn v35_matches_the_kernel() {
    let (mut fs, mut dev) = open("v35.img");
    assert_eq!(fs.format(), Format::V3_5);
    assert_eq!(fs.block_size(), 4096);
    assert_eq!(fs.name_hash(), NameHash::Tea);
    assert!(!fs.has_custom_journal());
    assert_eq!(fs.label(), "");
    assert!(fs.tree_height() >= 3, "height {}", fs.tree_height());
    let m = manifest("v35.manifest");
    assert!(check(&mut fs, &mut dev, &m, true, &[]) > 2100);

    // The far end of a 32-bit key offset.
    let far = format!("{FLAT}far.bin");
    let at = (1u64 << 31) - 20000;
    let a = fs.getattr(&mut dev, Path::new(&far)).unwrap();
    assert_eq!(a.size, at + 5000);
    assert_eq!(read_range(&mut fs, &mut dev, &far, at, 5000), text(9, 5000));
    assert!(
        read_range(&mut fs, &mut dev, &far, at - 70000, 70000)
            .iter()
            .all(|&b| b == 0)
    );
    let holes = read_all(&mut fs, &mut dev, &format!("{FLAT}holes.bin"));
    assert_eq!(holes[..5000], text(7, 5000));
    assert_eq!(holes[(1 << 20) + 3..(1 << 20) + 7003], text(8, 7000));
    assert_eq!(
        fs.read_symlink(&mut dev, &format!("{FLAT}sl_short"))
            .unwrap(),
        "files/f100"
    );
    let chr = fs
        .getattr(&mut dev, Path::new(&format!("{FLAT}dev-c")))
        .unwrap();
    assert_eq!((chr.kind, chr.rdev), (EntryKind::Char, (4 << 8) | 65));
    // No attribute store on this format.
    assert!(fs.xattrs(&mut dev, &far).unwrap().is_empty());
}

#[test]
fn superblock_at_8_kib() {
    // The oldest volumes keep the superblock at byte 8192. Block numbers
    // are absolute, so moving the superblock of a 3.5 volume gives one.
    let mut img = cached("v35.img").to_vec();
    let sb = img[65536..65536 + 204].to_vec();
    img[65536..65536 + 204].fill(0);
    img[8192..8192 + 204].copy_from_slice(&sb);
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(reiserfs::probe(&mut dev).unwrap());
    let mut fs = Reiserfs::open(&mut dev).unwrap();
    assert_eq!(fs.superblock_offset(), 8192);
    assert_eq!(fs.format(), Format::V3_5);
    let path = format!("{FLAT}files-f12345");
    assert_eq!(read_all(&mut fs, &mut dev, &path), text(12345, 12345));
    assert!(fs.list_path(&mut dev, "").unwrap().len() > 2100);
}

#[test]
fn rupasov_matches_the_kernel() {
    let (mut fs, mut dev) = open("rupasov.img");
    assert_eq!(fs.format(), Format::V3_6);
    assert_eq!(fs.block_size(), 1024);
    assert_eq!(fs.name_hash(), NameHash::Rupasov);
    assert!(!fs.has_custom_journal());
    assert!(fs.tree_height() >= 4, "height {}", fs.tree_height());
    let m = manifest("rupasov.manifest");
    assert!(check(&mut fs, &mut dev, &m, true, &[]) > 1200);
    // A dense file over many indirect items, read at odd positions.
    let want = text(3, 300_000);
    assert!(read_all(&mut fs, &mut dev, "files/dense") == want);
    for (at, n) in [
        (1023u64, 3usize),
        (249_855, 1026),
        (299_000, 1000),
        (123_456, 65_536),
    ] {
        assert!(
            read_range(&mut fs, &mut dev, "files/dense", at, n)
                == want[at as usize..at as usize + n]
        );
    }
}

#[test]
fn smallest_and_largest_block_sizes() {
    for (name, bs, label) in [("bs512.img", 512, ""), ("bs8192.img", 8192, "big-blocks")] {
        let (mut fs, mut dev) = open(name);
        assert_eq!(fs.block_size(), bs);
        assert_eq!(fs.format(), Format::V3_6);
        assert_eq!(fs.label(), label);
        assert!(fs.list_path(&mut dev, "/").unwrap().is_empty());
        let root = fs.getattr(&mut dev, Path::new("/")).unwrap();
        assert_eq!((root.kind, root.inode), (EntryKind::Dir, 2));
        let s = fs.statfs(&mut dev).unwrap();
        assert_eq!(s.block_size, bs);
        assert!(s.blocks_free > 0 && s.blocks_free < s.blocks);
    }
}

// ---------------------------------------------------------------------
// Journal
// ---------------------------------------------------------------------

#[test]
fn unreplayed_journal_is_applied_in_memory() {
    let m = manifest("dirty.manifest");
    let (mut fs, mut dev) = open("dirty.img");
    assert!(!fs.is_clean());
    assert!(fs.replayed_transactions() > 0);
    // `user.late` was set just before the snapshot: its directory entry
    // is in the journal, but the kernel had not written its body yet
    // (attribute data is not ordered before the commit), so the image
    // holds a header-less attribute file that the kernel cannot read
    // back either. Such an attribute is not listed.
    assert!(check(&mut fs, &mut dev, &m, false, &["files/f12345"]) > 500);
    assert_eq!(read_all(&mut fs, &mut dev, "last"), b"last file\n");
    assert_eq!(read_all(&mut fs, &mut dev, "after.txt"), text(21, 30000));
    assert_eq!(fs.list_path(&mut dev, "new").unwrap().len(), 200);
    assert_eq!(
        read_all(&mut fs, &mut dev, "files/f100")[100..],
        *b"APPENDED"
    );
    // The device is untouched.
    let mut after = vec![0; dev.total_size() as usize];
    dev.read_at(0, &mut after).unwrap();
    assert!(after == **cached("dirty.img"));

    // Without replay the volume shows its older, on-disk state.
    let mut dev = mem("dirty.img");
    let options = Options {
        skip_replay: true,
        ..Options::default()
    };
    let mut raw = Reiserfs::open_with(&mut dev, options).unwrap();
    assert_eq!(raw.replayed_transactions(), 0);
    assert!(raw.getattr(&mut dev, Path::new("last")).is_err());
    assert!(raw.getattr(&mut dev, Path::new("new")).is_err());
}

#[test]
fn journal_on_a_separate_device() {
    let m = manifest("extjournal.manifest");
    let mut dev = mem("extjournal.img");
    let mut journal = mem("extjournal_dev.img");
    let options = Options {
        journal: Some(&mut journal),
        ..Options::default()
    };
    let mut fs = Reiserfs::open_with(&mut dev, options).unwrap();
    assert_eq!(fs.format(), Format::V3_5);
    assert!(fs.has_custom_journal() && fs.journal_is_external());
    assert!(fs.replayed_transactions() > 0);
    assert!(check(&mut fs, &mut dev, &m, false, &[]) > 500);
    assert_eq!(
        read_all(&mut fs, &mut dev, &format!("{FLAT}last")),
        b"last file\n"
    );

    // Without the journal device the volume opens as it is on disk.
    let (mut raw, mut dev) = open("extjournal.img");
    assert!(raw.journal_is_external());
    assert_eq!(raw.replayed_transactions(), 0);
    assert!(
        raw.getattr(&mut dev, Path::new(&format!("{FLAT}last")))
            .is_err()
    );

    // A device that is not this volume's journal is refused.
    for wrong in ["dirty.img", "bs512.img"] {
        let mut dev = mem("extjournal.img");
        let mut journal = mem(wrong);
        let options = Options {
            journal: Some(&mut journal),
            ..Options::default()
        };
        assert!(Reiserfs::open_with(&mut dev, options).is_err(), "{wrong}");
    }
}

// ---------------------------------------------------------------------
// Detection and robustness
// ---------------------------------------------------------------------

#[test]
fn probe_rejects_foreign_data() {
    for bytes in [vec![], vec![0; 100], vec![0xff; 70000], vec![0; 1 << 20]] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!reiserfs::probe(&mut dev).unwrap());
        assert!(Reiserfs::open(&mut dev).is_err());
    }
    // The magic alone, with an impossible block size.
    let mut img = vec![0; 1 << 17];
    img[65536 + 52..65536 + 61].copy_from_slice(b"ReIsEr2Fs");
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(!reiserfs::probe(&mut dev).unwrap());
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Open and walk a (possibly damaged) image: every call may fail, none
/// may panic, hang or allocate without bound. Visits at most `budget`
/// entries.
fn exercise(dev: &mut MemoryBackend, journal: Option<&mut MemoryBackend>, mut budget: usize) {
    let _ = reiserfs::probe(dev);
    let options = Options {
        journal: journal.map(|j| j as &mut dyn BlockDevice),
        ..Options::default()
    };
    let Ok(mut fs) = Reiserfs::open_with(dev, options) else {
        return;
    };
    let _ = fs.statfs(dev);
    let mut dirs = vec![(String::new(), 0)];
    while let Some((dir, depth)) = dirs.pop() {
        let _ = fs.xattrs(dev, &dir);
        let Ok(list) = fs.list_path(dev, &dir) else {
            continue;
        };
        for e in list.iter().take(24) {
            if budget == 0 {
                return;
            }
            budget -= 1;
            let path = format!("{dir}/{}", e.name);
            let _ = fs.getattr(dev, Path::new(&path));
            let _ = fs.xattrs(dev, &path);
            match e.kind {
                EntryKind::Dir if depth < 8 => dirs.push((path, depth + 1)),
                EntryKind::Symlink => {
                    let _ = fs.read_symlink(dev, &path);
                }
                EntryKind::Regular => {
                    if let Ok(mut r) = fs.open_file_ro(dev, Path::new(&path)) {
                        let len = r.len();
                        let mut buf = vec![0; 20000];
                        let _ = r.read(&mut buf);
                        let _ = r.seek(SeekFrom::Start(len / 2));
                        let _ = r.read(&mut buf);
                        let _ = r.seek(SeekFrom::Start(len.saturating_sub(100)));
                        let _ = r.read(&mut buf);
                    }
                }
                _ => {}
            }
        }
    }
}

#[test]
fn truncated_images_never_panic() {
    for name in ["bs512.img", "dirty.img", "rupasov.img"] {
        let img = cached(name);
        let mut cuts: Vec<usize> = (0..300).map(|i| 65536 - 100 + i).collect();
        cuts.extend((0..img.len()).step_by(img.len() / 61 + 1));
        cuts.extend([0, 1, 8191, 8192, 8396, 65536, 65740, img.len() - 1]);
        for cut in cuts {
            let mut dev = MemoryBackend::from_bytes(img[..cut].to_vec());
            exercise(&mut dev, None, 60);
        }
    }
    let img = cached("extjournal_dev.img");
    for cut in (0..img.len()).step_by(img.len() / 23 + 1) {
        let mut dev = mem("extjournal.img");
        let mut journal = MemoryBackend::from_bytes(img[..cut].to_vec());
        exercise(&mut dev, Some(&mut journal), 40);
    }
}

/// Blocks that look like tree nodes (a plausible block head).
fn tree_blocks(img: &[u8], bs: usize) -> Vec<usize> {
    (0..img.len() / bs)
        .filter(|&b| {
            let h = &img[b * bs..b * bs + 6];
            let level = u16::from_le_bytes([h[0], h[1]]);
            let items = usize::from(u16::from_le_bytes([h[2], h[3]]));
            let free = usize::from(u16::from_le_bytes([h[4], h[5]]));
            (1..=5).contains(&level) && items > 0 && 24 + items * 24 + free <= bs
        })
        .collect()
}

#[test]
fn corrupted_superblock_and_root_never_panic() {
    // Every byte of the superblock and of the root leaf of a minimal
    // volume, several values each.
    let img = cached("bs512.img");
    let root = *tree_blocks(&img, 512).first().unwrap() * 512;
    let mut dev = mem("bs512.img");
    let spans = [65536..65536 + 204, root..root + 512];
    for at in spans.into_iter().flatten() {
        for value in [
            0x00,
            0xff,
            img[at] ^ 0x01,
            img[at] ^ 0x80,
            img[at].wrapping_add(1),
        ] {
            dev.write_at(at as u64, &[value]).unwrap();
            exercise(&mut dev, None, 20);
        }
        dev.write_at(at as u64, &[img[at]]).unwrap();
    }
}

fn fuzz(name: &'static str, bs: usize, journal: Option<&'static str>, rounds: usize, seed: u64) {
    let img = cached(name);
    let nodes = tree_blocks(&img, bs);
    assert!(nodes.len() > 8, "{name}: {} tree blocks", nodes.len());
    // Journal ring: description and commit blocks matter there.
    let first = u32::from_le_bytes(img[65536 + 12..65536 + 16].try_into().unwrap()) as usize;
    let mut rng = Rng(seed);
    let mut dev = mem(name);
    let mut jdev = journal.map(mem);
    for round in 0..rounds {
        let mut undo = Vec::new();
        for _ in 0..1 + rng.next() % 4 {
            let at = match (round + undo.len()) % 5 {
                // Superblock fields.
                0 => 65536 + (rng.next() % 76) as usize,
                // Node heads, keys and item headers.
                1 | 2 => {
                    let node = nodes[(rng.next() % nodes.len() as u64) as usize];
                    node * bs + (rng.next() % 200) as usize % bs
                }
                // Anywhere in a node (item bodies, child pointers).
                3 => {
                    let node = nodes[(rng.next() % nodes.len() as u64) as usize];
                    node * bs + (rng.next() % bs as u64) as usize
                }
                // The start of the journal ring and its header block.
                _ if journal.is_none() => {
                    (first + (rng.next() % 40) as usize) * bs + (rng.next() % 16) as usize
                }
                _ => 65536 + 12 + (rng.next() % 32) as usize,
            };
            let value = match rng.next() % 4 {
                0 => 0,
                1 => 0xff,
                2 => img[at] ^ (1 << (rng.next() % 8)),
                _ => rng.next() as u8,
            };
            dev.write_at(at as u64, &[value]).unwrap();
            undo.push(at);
        }
        if let Some(j) = jdev.as_mut() {
            let at = rng.next() % (40 * bs as u64);
            j.write_at(at, &[rng.next() as u8]).unwrap();
        }
        exercise(&mut dev, jdev.as_mut(), 120);
        for at in undo {
            dev.write_at(at as u64, &[img[at]]).unwrap();
        }
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    fuzz("dirty.img", 4096, None, 300, 0x9E37_79B9_7F4A_7C15);
    fuzz("rupasov.img", 1024, None, 300, 0xD1B5_4A32_D192_ED03);
    fuzz("v35.img", 4096, None, 150, 0x94D0_49BB_1331_11EB);
    fuzz(
        "extjournal.img",
        4096,
        Some("extjournal_dev.img"),
        150,
        0xBF58_476D_1CE4_E5B9,
    );
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let packed = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/reiserfs_rupasov.img.zst"
    ))
    .unwrap();
    let img =
        fstool::compression::decompress(fstool::compression::Algo::Zstd, &packed, 1 << 30).unwrap();
    let mut dev = fstool::block::MemoryBackend::from_bytes(img);
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Reiserfs);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "reiserfs");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
