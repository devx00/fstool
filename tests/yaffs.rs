//! YAFFS1/YAFFS2 reader tests against images written by the YAFFS tools.
//!
//! Every fixture is produced by `tests/yaffs_mkfixtures.sh`, run as root in
//! `docker run --rm -v "$PWD/tests:/out" debian:trixie-slim sh
//! /out/yaffs_mkfixtures.sh` (gcc 14.2, no mounts, plain files only). The
//! script builds everything from source:
//!
//! * yaffs2 (github.com/Aleph-One-Ltd/yaffs2) commit 783434154214:
//!   `utils/mkyaffsimage dir img [convert]` (YAFFS1, 512+16),
//!   `utils/mkyaffs2image dir img [convert]` (YAFFS2, 2048+64, and rebuilt
//!   with its `chunkSize`/`spareSize` macros set to 1024/32, 4096/128 and
//!   8192/256), `yaffs2_image_maker -i dir -o img -w work [-N] [-I] [-b]
//!   [-c size]`, and `scenario`: a program in the script that drives the
//!   YAFFS code itself (yaffs direct over its file-backed NAND simulator)
//!   through overwrites, truncations, deletions, renames, hard links,
//!   xattrs and enough rewriting to force garbage collection, then remounts
//!   and prints what YAFFS reads back (`yaffs_*.manifest`).
//!   `y2_scenario_head` is the same at commit 5355cd66f6cf, where YAFFS
//!   leaves the last 16 bytes of every chunk unused.
//! * yaffs2utils 0.2.8 (github.com/justsoso8/yaffs2utils) commit
//!   677cb395fb32: `mkyaffs2 [-e] [-p pagesize] [-s sparesize] dir img`,
//!   which places the tags in the free OOB bytes of the MTD layouts.
//!
//! The source trees (`full`, `mini`, `mini2`, `mini16`) are built by the
//! script as well; the expectations below restate them. Images are stored
//! with their runs of 0xff elided, see `unrle`.
//!
//! Nothing here is hand-made except where a test damages or rearranges a
//! tool-made image on purpose (bit errors, lost headers, wrong geometry).

#![cfg(feature = "yaffs")]

use fstool::Error;
use fstool::block::{BlockDevice, MemoryBackend};
use fstool::fs::yaffs::{self, ByteOrder, Geometry, Options, TagLayout, Yaffs};
use fstool::fs::{EntryKind, Filesystem};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

macro_rules! fixture {
    ($name:literal) => {
        unrle(include_bytes!(concat!("yaffs_", $name, ".img.rle")))
    };
}

macro_rules! manifest {
    ($name:literal) => {
        include_str!(concat!("yaffs_", $name, ".manifest"))
    };
}

/// Expand a fixture: [u32 LE literal length][literal][u32 LE 0xff count]...
fn unrle(packed: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = packed;
    let word = |rest: &mut &[u8]| {
        let (head, tail) = rest.split_at(4);
        *rest = tail;
        u32::from_le_bytes(head.try_into().unwrap()) as usize
    };
    while !rest.is_empty() {
        let lit = word(&mut rest);
        out.extend_from_slice(&rest[..lit]);
        rest = &rest[lit..];
        let run = word(&mut rest);
        out.resize(out.len() + run, 0xff);
    }
    out
}

const LE: ByteOrder = ByteOrder::Little;
const BE: ByteOrder = ByteOrder::Big;
const MTIME: u32 = 1_577_934_245; // 2020-01-02 03:04:05 UTC

fn geometry(
    chunk_size: u32,
    spare_size: u32,
    data_size: u32,
    layout: TagLayout,
    byte_order: ByteOrder,
    tags_ecc: bool,
) -> Geometry {
    Geometry {
        chunk_size,
        spare_size,
        data_size,
        layout,
        byte_order,
        tags_ecc,
    }
}

/// Probe and open without options, checking what was detected.
fn open(img: &[u8], expect: Geometry) -> (Yaffs, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(img.to_vec());
    assert!(yaffs::probe(&mut dev).unwrap(), "probe");
    let fs = Yaffs::open(&mut dev).unwrap();
    assert_eq!(fs.geometry(), expect);
    (fs, dev)
}

fn names(fs: &Yaffs, dev: &mut MemoryBackend, path: &str) -> Vec<String> {
    fs.list_path(dev, path)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect()
}

fn read(fs: &Yaffs, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// `count` lines of seven digits, as the generator's awk writes them.
fn numbers(count: u32) -> Vec<u8> {
    (0..count)
        .flat_map(|i| format!("{i:07}\n").into_bytes())
        .collect()
}

/// The `full` tree of the generator script.
fn check_full(fs: &mut Yaffs, dev: &mut MemoryBackend, hard_links: bool) {
    assert_eq!(
        names(fs, dev, "/"),
        ["bin", "dev", "empty", "etc", "lost+found", "many", "usr"]
    );
    assert_eq!(names(fs, dev, "/bin"), ["run-hard", "run.sh"]);
    assert_eq!(names(fs, dev, "/dev"), ["console", "fifo", "sda"]);
    assert!(names(fs, dev, "/empty").is_empty());
    assert!(names(fs, dev, "/lost+found").is_empty());
    assert_eq!(
        names(fs, dev, "/etc"),
        ["empty", "hello.txt", "init.d", "run-link"]
    );
    assert_eq!(names(fs, dev, "etc/init.d/"), ["S01run"]);
    let many: Vec<String> = names(fs, dev, "/many");
    let mut expect: Vec<String> = (0..12).map(|i| format!("f{i}")).collect();
    expect.sort();
    assert_eq!(many, expect);
    for i in 0..12 {
        assert_eq!(
            read(fs, dev, &format!("/many/f{i}")),
            format!("file {i}\n").as_bytes()
        );
    }
    let long = "L".repeat(255);
    assert_eq!(names(fs, dev, "/usr/share"), [long.as_str(), "doc"]);
    assert_eq!(read(fs, dev, &format!("/usr/share/{long}")), b"long name\n");
    assert_eq!(
        read(fs, dev, "/usr/share/doc/deep/deeper/deepest/leaf.txt"),
        b"deep file\n"
    );
    assert_eq!(
        read(
            fs,
            dev,
            "/usr/share/doc/deep/../deep/./deeper/deepest/leaf.txt"
        ),
        b"deep file\n"
    );

    // Regular files: contents, sizes, owners, modes, times.
    assert_eq!(read(fs, dev, "/etc/hello.txt"), b"hello yaffs\n");
    let hello = fs.lookup(dev, "/etc/hello.txt").unwrap().attrs;
    assert_eq!(hello.kind, EntryKind::Regular);
    assert_eq!((hello.mode, hello.uid, hello.gid), (0o640, 1000, 100));
    assert_eq!((hello.size, hello.blocks, hello.nlink), (12, 1, 1));
    assert_eq!(hello.mtime, 1_000_000_000);
    assert_eq!(fs.timestamps("/etc/hello.txt").unwrap().1, 1_000_000_000);
    assert!(read(fs, dev, "/etc/empty").is_empty());
    assert_eq!(fs.lookup(dev, "/etc/empty").unwrap().attrs.size, 0);

    let big = numbers(3125);
    assert_eq!(read(fs, dev, "/usr/big.bin"), big);
    let attrs = fs.lookup(dev, "/usr/big.bin").unwrap().attrs;
    assert_eq!((attrs.size, attrs.uid, attrs.gid), (25000, 1000, 100));
    assert_eq!((attrs.mode, attrs.mtime), (0o644, MTIME));
    assert_eq!(read(fs, dev, "/usr/zeros.bin"), vec![0; 2048]);
    {
        // Seeks across chunk boundaries of every geometry.
        let mut r = fs.open_file_reader(dev, "/usr/big.bin").unwrap();
        for (off, len) in [
            (0u64, 1usize),
            (511, 2),
            (2047, 3),
            (4095, 4100),
            (24990, 100),
        ] {
            r.seek(SeekFrom::Start(off)).unwrap();
            let mut got = vec![0; len];
            let mut n = 0;
            while n < len {
                match r.read(&mut got[n..]).unwrap() {
                    0 => break,
                    k => n += k,
                }
            }
            let end = (off as usize + len).min(big.len());
            assert_eq!(&got[..n], &big[off as usize..end], "at {off}");
        }
        assert_eq!(r.seek(SeekFrom::End(-8)).unwrap(), 24992);
        let mut tail = String::new();
        r.read_to_string(&mut tail).unwrap();
        assert_eq!(tail, "0003124\n");
    }

    // Directories.
    let usr = fs.lookup(dev, "/usr").unwrap().attrs;
    assert_eq!(usr.kind, EntryKind::Dir);
    assert_eq!((usr.mode, usr.uid, usr.gid), (0o755, 33, 44));
    assert_eq!(fs.lookup(dev, "/empty").unwrap().attrs.mode, 0o1777);
    let root = fs.lookup(dev, "/").unwrap().attrs;
    assert_eq!((root.kind, root.inode), (EntryKind::Dir, 1));
    assert_eq!(fs.lookup(dev, "/lost+found").unwrap().attrs.inode, 2);

    // Symbolic links.
    assert_eq!(
        Yaffs::read_symlink(fs, dev, "/etc/run-link").unwrap(),
        "../bin/run.sh"
    );
    assert_eq!(
        Yaffs::read_symlink(fs, dev, "/usr/abs-link").unwrap(),
        "/absolute/target"
    );
    let link = fs.lookup(dev, "/etc/run-link").unwrap().attrs;
    assert_eq!((link.kind, link.size), (EntryKind::Symlink, 13));
    assert!(Yaffs::read_symlink(fs, dev, "/etc/hello.txt").is_err());

    // Hard links share one object.
    let script = b"#!/bin/sh\necho hi\n";
    for path in ["/bin/run.sh", "/bin/run-hard", "/etc/init.d/S01run"] {
        assert_eq!(read(fs, dev, path), script, "{path}");
        let a = fs.lookup(dev, path).unwrap().attrs;
        assert_eq!((a.kind, a.mode, a.size), (EntryKind::Regular, 0o755, 18));
        if hard_links {
            assert_eq!(a.nlink, 3, "{path}");
        }
    }
    if hard_links {
        let ino = fs.lookup(dev, "/bin/run.sh").unwrap().attrs.inode;
        assert_eq!(fs.lookup(dev, "/bin/run-hard").unwrap().attrs.inode, ino);
        assert_eq!(
            fs.lookup(dev, "/etc/init.d/S01run").unwrap().attrs.inode,
            ino
        );
        let listed = fs.list_path(dev, "/bin").unwrap();
        assert!(listed.iter().all(|e| e.inode == ino && e.size == 18));
    }

    // Device nodes and the fifo.
    let console = fs.lookup(dev, "/dev/console").unwrap().attrs;
    assert_eq!(
        (console.kind, console.mode, console.rdev),
        (EntryKind::Char, 0o600, (5 << 8) | 1)
    );
    let sda = fs.lookup(dev, "/dev/sda").unwrap().attrs;
    assert_eq!((sda.kind, sda.rdev), (EntryKind::Block, 8 << 8));
    let fifo = fs.lookup(dev, "/dev/fifo").unwrap().attrs;
    assert_eq!((fifo.kind, fifo.rdev), (EntryKind::Fifo, 0));
    assert!(fs.open_file_reader(dev, "/dev/console").is_err());
    assert!(fs.open_file_reader(dev, "/usr").is_err());

    assert!(fs.lookup(dev, "/nope").is_err());
    assert!(fs.lookup(dev, "/etc/hello.txt/x").is_err());
    assert!(fs.list_path(dev, "/etc/hello.txt").is_err());
    assert!(fs.xattrs(dev, "/etc/hello.txt").unwrap().is_empty());
}

/// The `mini` tree; `extras` adds what `mini2` has on top, `lines` is the
/// length of `dir/data.bin`.
fn check_mini(fs: &mut Yaffs, dev: &mut MemoryBackend, extras: bool, lines: u32) {
    let root = names(fs, dev, "/");
    if extras {
        assert_eq!(root, ["dir", "hello.txt", "link", "lost+found"]);
        assert_eq!(names(fs, dev, "/dir"), ["data.bin", "hard", "tty"]);
    } else {
        assert_eq!(root, ["dir", "hello.txt", "lost+found"]);
        assert_eq!(names(fs, dev, "/dir"), ["data.bin"]);
    }
    assert_eq!(read(fs, dev, "/hello.txt"), b"hello yaffs\n");
    let data = numbers(lines);
    assert_eq!(read(fs, dev, "/dir/data.bin"), data);
    let attrs = fs.lookup(dev, "/dir/data.bin").unwrap().attrs;
    assert_eq!(
        (attrs.kind, attrs.size),
        (EntryKind::Regular, data.len() as u64)
    );
    assert_eq!(attrs.mode, 0o644);
    let hello = fs.lookup(dev, "/hello.txt").unwrap().attrs;
    assert_eq!(hello.mode, 0o640);
    let dir = fs.lookup(dev, "/dir").unwrap().attrs;
    assert_eq!((dir.kind, dir.mode), (EntryKind::Dir, 0o750));
    assert_eq!(dir.size, u64::from(fs.geometry().data_size));
    if extras {
        assert_eq!((hello.uid, hello.gid, hello.mtime), (1000, 100, MTIME));
        assert_eq!(hello.nlink, 2);
        assert_eq!(Yaffs::read_symlink(fs, dev, "/link").unwrap(), "hello.txt");
        assert_eq!(read(fs, dev, "/dir/hard"), b"hello yaffs\n");
        let hard = fs.lookup(dev, "/dir/hard").unwrap().attrs;
        assert_eq!((hard.inode, hard.nlink, hard.mode), (hello.inode, 2, 0o640));
        let tty = fs.lookup(dev, "/dir/tty").unwrap().attrs;
        assert_eq!((tty.kind, tty.rdev), (EntryKind::Char, (4 << 8) | 64));
    }
    let st = fs.stats_for_test(dev);
    assert_eq!(st.block_size, fs.geometry().data_size);
    assert_eq!(st.name_max, 255);
}

trait StatsForTest {
    fn stats_for_test(&mut self, dev: &mut MemoryBackend) -> fstool::fs::StatFs;
}

impl StatsForTest for Yaffs {
    fn stats_for_test(&mut self, dev: &mut MemoryBackend) -> fstool::fs::StatFs {
        self.statfs(dev).unwrap()
    }
}

#[test]
fn yaffs1_mkyaffsimage() {
    let img = fixture!("y1_mkyaffsimage");
    let (mut fs, mut dev) = open(
        &img,
        geometry(512, 16, 512, TagLayout::Yaffs1Spare, LE, true),
    );
    assert_eq!(fs.version(), 1);
    check_full(&mut fs, &mut dev, true);
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!((st.block_size, st.blocks), (512, img.len() as u64 / 528));
    assert_eq!(st.blocks_free, 0);
}

#[test]
fn yaffs1_mkyaffsimage_big_endian() {
    let img = fixture!("y1_mkyaffsimage_be");
    let (mut fs, mut dev) = open(
        &img,
        geometry(512, 16, 512, TagLayout::Yaffs1Spare, BE, true),
    );
    check_mini(&mut fs, &mut dev, true, 1100);
}

#[test]
fn yaffs1_mtd_layout_from_yaffs2utils() {
    for (img, order) in [
        (fixture!("y1_mkyaffs2"), LE),
        (fixture!("y1_mkyaffs2_be"), BE),
    ] {
        let layout = TagLayout::Yaffs1Packed { offset: 8 };
        let (mut fs, mut dev) = open(&img, geometry(512, 16, 512, layout, order, true));
        assert_eq!(fs.version(), 1);
        check_mini(&mut fs, &mut dev, true, 1100);
    }
}

#[test]
fn yaffs2_mkyaffs2image() {
    let img = fixture!("y2_mkyaffs2image");
    let layout = TagLayout::Yaffs2 { offset: 0 };
    let (mut fs, mut dev) = open(&img, geometry(2048, 64, 2048, layout, LE, true));
    assert_eq!(fs.version(), 2);
    check_full(&mut fs, &mut dev, true);
}

#[test]
fn yaffs2_mkyaffs2image_geometries() {
    let layout = TagLayout::Yaffs2 { offset: 0 };
    for (img, chunk, spare) in [
        (fixture!("y2_mkyaffs2image_1024-32"), 1024, 32),
        (fixture!("y2_mkyaffs2image_4096-128"), 4096, 128),
        (fixture!("y2_mkyaffs2image_8192-256"), 8192, 256),
    ] {
        let (mut fs, mut dev) = open(&img, geometry(chunk, spare, chunk, layout, LE, true));
        check_mini(&mut fs, &mut dev, true, 1100);
    }
    // `convert` swaps the object headers but leaves the tags alone.
    let img = fixture!("y2_mkyaffs2image_be");
    let (mut fs, mut dev) = open(&img, geometry(2048, 64, 2048, layout, LE, true));
    check_mini(&mut fs, &mut dev, true, 1100);
}

#[test]
fn yaffs2_mtd_layout_from_yaffs2utils() {
    let layout = TagLayout::Yaffs2 { offset: 2 };
    let img = fixture!("y2_mkyaffs2");
    let (mut fs, mut dev) = open(&img, geometry(2048, 64, 2048, layout, LE, true));
    check_full(&mut fs, &mut dev, true);
    for (img, chunk, spare, order, lines) in [
        (fixture!("y2_mkyaffs2_be"), 2048, 64, BE, 1100),
        (fixture!("y2_mkyaffs2_4096-128"), 4096, 128, LE, 1100),
        (fixture!("y2_mkyaffs2_4096-224"), 4096, 224, LE, 1100),
        (fixture!("y2_mkyaffs2_8192-448"), 8192, 448, LE, 1100),
        (fixture!("y2_mkyaffs2_16384-512"), 16384, 512, LE, 5120),
    ] {
        let (mut fs, mut dev) = open(&img, geometry(chunk, spare, chunk, layout, order, true));
        check_mini(&mut fs, &mut dev, true, lines);
    }
}

#[test]
fn yaffs2_image_maker() {
    let oob = TagLayout::Yaffs2 { offset: 0 };
    let inband = TagLayout::Yaffs2Inband;
    for (img, expect) in [
        // Records of chunk + 28 bytes: tags with ECC.
        (
            fixture!("y2_maker_ecc"),
            geometry(2048, 28, 2048, oob, LE, true),
        ),
        // Records of chunk + 16 bytes: tags without ECC.
        (
            fixture!("y2_maker_noecc"),
            geometry(2048, 16, 2048, oob, LE, false),
        ),
        (
            fixture!("y2_maker_noecc_be"),
            geometry(2048, 16, 2048, oob, BE, false),
        ),
        // No spare at all: tags in the last 16 bytes of each chunk.
        (
            fixture!("y2_maker_inband"),
            geometry(2048, 0, 2032, inband, LE, false),
        ),
        (
            fixture!("y2_maker_inband_be"),
            geometry(2048, 0, 2032, inband, BE, false),
        ),
        (
            fixture!("y2_maker_inband_4096"),
            geometry(4096, 0, 4080, inband, LE, false),
        ),
    ] {
        let (mut fs, mut dev) = open(&img, expect);
        check_mini(&mut fs, &mut dev, false, 1100);
    }
}

fn fnv(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x100_0000_01b3);
    }
}

/// The hash the scenario program prints: FNV-1a over the whole file, or
/// over its first and last 64 KiB when it is larger than 1 MiB.
fn content_hash(fs: &Yaffs, dev: &mut MemoryBackend, path: &str, size: u64) -> u64 {
    let mut r = fs.open_file_reader(dev, path).unwrap();
    let mut hash = 0xcbf2_9ce4_8422_2325;
    let mut buf = vec![0; 65536];
    if size > 1 << 20 {
        r.read_exact(&mut buf).unwrap();
        fnv(&mut hash, &buf);
        r.seek(SeekFrom::End(-65536)).unwrap();
        r.read_exact(&mut buf).unwrap();
        fnv(&mut hash, &buf);
    } else {
        let mut all = Vec::new();
        r.read_to_end(&mut all).unwrap();
        assert_eq!(all.len() as u64, size, "{path}");
        fnv(&mut hash, &all);
    }
    hash
}

/// Every path below `dir`, depth first.
fn tree(fs: &Yaffs, dev: &mut MemoryBackend, dir: &str, out: &mut BTreeSet<String>) {
    for e in fs.list_path(dev, dir).unwrap() {
        let path = format!("{dir}/{}", e.name);
        if e.kind == EntryKind::Dir {
            tree(fs, dev, &path, out);
        }
        assert!(out.insert(path));
    }
}

/// Compare an opened image with what YAFFS itself listed after remounting
/// it (see `manifest()` in the generator's scenario program).
fn check_manifest(fs: &mut Yaffs, dev: &mut MemoryBackend, manifest: &str) {
    let mut paths = BTreeSet::new();
    let mut xattrs: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    for line in manifest.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        if f[0] == "X" {
            let value = (0..f[3].len() / 2)
                .map(|i| u8::from_str_radix(&f[3][2 * i..2 * i + 2], 16).unwrap())
                .collect();
            xattrs
                .entry(f[1].to_string())
                .or_default()
                .insert(f[2].to_string(), value);
            continue;
        }
        let path = f[1];
        paths.insert(path.to_string());
        let num = |i: usize| f[i].parse::<i64>().unwrap();
        let a = fs.lookup(dev, path).unwrap().attrs;
        let name = path.rsplit('/').next().unwrap();
        let kind = match (f[0], name) {
            ("D", _) => EntryKind::Dir,
            ("F", _) => EntryKind::Regular,
            ("L", _) => EntryKind::Symlink,
            // The direct interface has no stat type for these.
            ("?", "chr") => EntryKind::Char,
            ("?", "blk") => EntryKind::Block,
            ("?", "fifo") => EntryKind::Fifo,
            ("?", "sock") => EntryKind::Socket,
            other => panic!("unexpected manifest entry {other:?}"),
        };
        assert_eq!(a.kind, kind, "{path}");
        assert_eq!(a.mode, u16::from_str_radix(f[2], 8).unwrap(), "{path} mode");
        assert_eq!(i64::from(a.nlink), num(5), "{path} nlink");
        assert_eq!(i64::from(a.inode), num(6), "{path} inode");
        assert_eq!(a.size as i64, num(7), "{path} size");
        // The driver makes lost+found up at mount time, clock included.
        if path != "/lost+found" {
            assert_eq!(
                fs.timestamps(path).unwrap(),
                (num(8), num(9), num(10)),
                "{path} times"
            );
            assert_eq!(i64::from(a.mtime), num(9).min(i64::from(u32::MAX)));
        }
        assert_eq!(i64::from(a.rdev), num(11), "{path} rdev");
        match kind {
            EntryKind::Regular => {
                let hash = content_hash(fs, dev, path, a.size);
                assert_eq!(format!("{hash:016x}"), f[12], "{path} content");
            }
            EntryKind::Symlink => assert_eq!(Yaffs::read_symlink(fs, dev, path).unwrap(), f[12]),
            _ => {}
        }
    }
    let mut listed = BTreeSet::new();
    tree(fs, dev, "", &mut listed);
    assert_eq!(listed, paths);
    for path in &paths {
        let got: BTreeMap<String, Vec<u8>> = fs
            .xattrs(dev, path)
            .unwrap()
            .into_iter()
            .map(|x| (x.name, x.value))
            .collect();
        assert_eq!(&got, xattrs.get(path).unwrap_or(&BTreeMap::new()), "{path}");
    }
}

/// The byte the scenario program writes at `off` in generation `gen`.
fn pat(generation: u64, off: u64) -> u8 {
    (off * 131 + generation * 29 + (off >> 9) * 7 + 1) as u8
}

/// What the scenario leaves behind, beyond the manifest: the bytes of the
/// files whose history matters, computed from the workload.
fn check_scenario(fs: &mut Yaffs, dev: &mut MemoryBackend) {
    let c = u64::from(fs.geometry().data_size);
    assert_eq!(read(fs, dev, "/a.txt"), b"hello yaffs\n");
    assert_eq!(read(fs, dev, "/d/a-hard"), b"hello yaffs\n");
    assert_eq!(read(fs, dev, "/l2"), b"linked\n");
    assert_eq!(read(fs, dev, "/d/l1"), b"linked\n");
    assert_eq!(read(fs, dev, "/d/late"), b"late\n");
    // The direct interface stops names at 254 characters.
    assert_eq!(
        read(fs, dev, &format!("/d/{}", "N".repeat(254))),
        b"long name\n"
    );

    // Overwritten in place twice: the newest copy of each chunk wins.
    let big: Vec<u8> = (0..12 * c + 123)
        .map(|off| {
            if (10 * c..11 * c).contains(&off) {
                pat(3, off)
            } else if (3 * c + 17..3 * c + 17 + 2 * c + c / 2).contains(&off) {
                pat(2, off)
            } else {
                pat(1, off)
            }
        })
        .collect();
    assert_eq!(read(fs, dev, "/big.bin"), big);

    // Cut to 3 chunks + 10 bytes, then written again at chunk 7: what was
    // cut off must read as a hole, not as the old data still on flash.
    let shrink: Vec<u8> = (0..7 * c + 300)
        .map(|off| match off {
            o if o < 3 * c + 10 => pat(1, o),
            o if o >= 7 * c => pat(2, o),
            _ => 0,
        })
        .collect();
    assert_eq!(read(fs, dev, "/shrink.bin"), shrink);

    // A hole between two written ranges.
    let holes = read(fs, dev, "/holes.bin");
    assert_eq!(holes.len() as u64, 6 * c + 150);
    for (off, &b) in holes.iter().enumerate() {
        let off = off as u64;
        let data = off < 100 || off >= 6 * c + 50;
        assert_eq!(b, if data { pat(1, off) } else { 0 }, "holes.bin at {off}");
    }

    // The rename replaced x2 by the two chunks of x1.
    let x2: Vec<u8> = (0..2 * c).map(|off| pat(1, off)).collect();
    assert_eq!(read(fs, dev, "/x2"), x2);
    // 45 rewrites: only the last generation is live.
    let churn: Vec<u8> = (0..3 * c + 7).map(|off| pat(144, off)).collect();
    assert_eq!(read(fs, dev, "/churn.bin"), churn);

    // Deleted, renamed away, unlinked, removed.
    for gone in ["/gone.bin", "/x1", "/orig", "/tmpdir"] {
        assert!(fs.lookup(dev, gone).is_err(), "{gone}");
    }
    assert!(names(fs, dev, "/lost+found").is_empty());
    assert!(names(fs, dev, "/empty").is_empty());

    assert_eq!(Yaffs::read_symlink(fs, dev, "/sym").unwrap(), "a.txt");
    assert_eq!(
        Yaffs::read_symlink(fs, dev, "/d/longsym").unwrap(),
        "t".repeat(150)
    );
    let chr = fs.lookup(dev, "/d/chr").unwrap().attrs;
    assert_eq!((chr.uid, chr.gid, chr.rdev), (1000, 100, (4 << 8) | 65));
    assert_eq!(fs.lookup(dev, "/d/blk").unwrap().attrs.gid, 6);
    // 64-bit times survive in full; the 32-bit view saturates.
    assert_eq!(fs.timestamps("/d/sub").unwrap().1, 6_000_000_000);
    assert_eq!(fs.timestamps("/a.txt").unwrap().0, 1_000_000_000);

    let st = fs.statfs(dev).unwrap();
    assert_eq!(st.blocks, 160);
    assert!(st.blocks_free > 0 && st.blocks_free < 160);
}

#[test]
fn yaffs2_scenario() {
    let img = fixture!("y2_scenario");
    let layout = TagLayout::Yaffs2 { offset: 0 };
    let (mut fs, mut dev) = open(&img, geometry(1024, 64, 1024, layout, LE, true));
    check_manifest(&mut fs, &mut dev, manifest!("y2_scenario"));
    check_scenario(&mut fs, &mut dev);

    // A size past 4 GiB: the high word of the header. The scenario wrote
    // 700 bytes across the 4 GiB mark and the chunks are on flash, but this
    // YAFFS revision computes file extents in 32 bits and recorded 2148
    // bytes (which is also what its remount reports). So this one case is
    // patched by hand: the newest header gets the size it should have had.
    assert_eq!(fs.lookup(&mut dev, "/huge.bin").unwrap().attrs.size, 2148);
    let rec = 1088;
    let header = (0..img.len() / rec)
        .rfind(|i| img[i * rec + 10..].starts_with(b"huge.bin\0"))
        .unwrap();
    let mut patched = img.clone();
    let size = 0x1_0000_0000u64 - 50 + 700;
    patched[header * rec + 292..][..4].copy_from_slice(&(size as u32).to_le_bytes());
    patched[header * rec + 496..][..4].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
    let mut dev = MemoryBackend::from_bytes(patched);
    let fs = Yaffs::open(&mut dev).unwrap();
    let huge = fs.lookup(&mut dev, "/huge.bin").unwrap().attrs;
    assert_eq!((huge.size, huge.blocks), (size, size.div_ceil(512)));
    let mut r = fs.open_file_reader(&mut dev, "/huge.bin").unwrap();
    let mut head = vec![0; 2 * 1024 + 200];
    r.read_exact(&mut head).unwrap();
    for (off, &b) in head.iter().enumerate() {
        let expect = if off < 2 * 1024 + 100 {
            pat(1, off as u64)
        } else {
            0
        };
        assert_eq!(b, expect, "huge.bin at {off}");
    }
    r.seek(SeekFrom::Start(0x1_0000_0000 - 60)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail.len(), 710);
    assert_eq!(&tail[..10], &[0; 10]);
    for (i, &b) in tail[10..].iter().enumerate() {
        assert_eq!(
            b,
            pat(2, 0x1_0000_0000 - 50 + i as u64),
            "huge.bin tail {i}"
        );
    }
    let mut fs = fs;

    // Extended attributes, also through the trait.
    let x = fs.list_xattrs(&mut dev, Path::new("/big.bin")).unwrap();
    let mut got: Vec<(&str, &[u8])> = x.iter().map(|p| (p.name.as_str(), &p.value[..])).collect();
    got.sort();
    let two: Vec<u8> = (200..240).collect();
    assert_eq!(got, [("user.one", &b"1"[..]), ("user.two", &two[..])]);
    let x = fs.xattrs(&mut dev, "/sym").unwrap();
    assert_eq!(
        (x.len(), x[0].name.as_str(), x[0].value.len()),
        (1, "user.onlink", 0)
    );
}

#[test]
fn yaffs2_scenario_variants() {
    let oob = TagLayout::Yaffs2 { offset: 0 };
    let inband = TagLayout::Yaffs2Inband;
    for (img, manifest, expect) in [
        (
            fixture!("y2_scenario_noecc_be"),
            manifest!("y2_scenario_noecc_be"),
            geometry(1024, 64, 1024, oob, BE, false),
        ),
        (
            fixture!("y2_scenario_inband"),
            manifest!("y2_scenario_inband"),
            geometry(1024, 0, 1008, inband, LE, false),
        ),
        (
            fixture!("y2_scenario_inband_be"),
            manifest!("y2_scenario_inband_be"),
            geometry(1024, 0, 1008, inband, BE, false),
        ),
        // Tags in the spare, yet only 1008 bytes used per chunk.
        (
            fixture!("y2_scenario_head"),
            manifest!("y2_scenario_head"),
            geometry(1024, 64, 1008, oob, LE, true),
        ),
    ] {
        let (mut fs, mut dev) = open(&img, expect);
        check_manifest(&mut fs, &mut dev, manifest);
        check_scenario(&mut fs, &mut dev);
    }
}

#[test]
fn yaffs1_scenario() {
    let img = fixture!("y1_scenario");
    let (mut fs, mut dev) = open(
        &img,
        geometry(512, 16, 512, TagLayout::Yaffs1Spare, LE, true),
    );
    check_manifest(&mut fs, &mut dev, manifest!("y1_scenario"));
    check_scenario(&mut fs, &mut dev);
    // No room for extended attributes behind a 512-byte header.
    assert!(fs.xattrs(&mut dev, "/big.bin").unwrap().is_empty());
}

#[test]
fn explicit_options() {
    let img = fixture!("y2_mkyaffs2_be");
    let mut dev = MemoryBackend::from_bytes(img.clone());
    let full = Options {
        chunk_size: Some(2048),
        spare_size: Some(64),
        layout: Some(TagLayout::Yaffs2 { offset: 2 }),
        byte_order: Some(BE),
        inband_tags: Some(false),
        tags_ecc: Some(true),
        data_size: Some(2048),
        chunks_per_block: Some(64),
    };
    let mut fs = Yaffs::open_with(&mut dev, full.clone()).unwrap();
    check_mini(&mut fs, &mut dev, true, 1100);
    // Any subset narrows detection.
    let partial = Options {
        chunk_size: Some(2048),
        byte_order: Some(BE),
        ..Options::default()
    };
    let mut fs = Yaffs::open_with(&mut dev, partial).unwrap();
    check_mini(&mut fs, &mut dev, true, 1100);

    // Options that do not describe the image.
    for wrong in [
        Options {
            byte_order: Some(LE),
            ..full.clone()
        },
        Options {
            layout: Some(TagLayout::Yaffs2 { offset: 0 }),
            ..full.clone()
        },
        Options {
            chunk_size: Some(4096),
            spare_size: None,
            data_size: None,
            ..full.clone()
        },
        Options {
            layout: None,
            inband_tags: Some(true),
            ..full.clone()
        },
    ] {
        let err = Yaffs::open_with(&mut dev, wrong).err().unwrap();
        assert!(matches!(err, Error::InvalidImage(_)), "{err}");
    }
    // Options that contradict themselves or cannot be.
    for bad in [
        Options {
            inband_tags: Some(true),
            ..full.clone()
        },
        Options {
            spare_size: Some(8),
            ..full.clone()
        },
        Options {
            chunk_size: Some(100),
            ..full.clone()
        },
        Options {
            chunks_per_block: Some(0),
            ..full.clone()
        },
        Options {
            data_size: Some(4096),
            ..full.clone()
        },
    ] {
        let err = Yaffs::open_with(&mut dev, bad).err().unwrap();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
    }

    // Blank flash is an empty filesystem once its geometry is given.
    let mut blank = MemoryBackend::from_bytes(vec![0xff; 2112 * 8]);
    assert!(!yaffs::probe(&mut blank).unwrap());
    assert!(Yaffs::open(&mut blank).is_err());
    let fs = Yaffs::open_with(&mut blank, full).unwrap();
    assert_eq!(names(&fs, &mut blank, "/"), ["lost+found"]);
    assert_eq!(fs.lookup(&mut blank, "/").unwrap().attrs.mode, 0o755);
}

/// A real NAND dump has erased blocks in front of, between and behind the
/// used ones.
#[test]
fn erased_blocks_around_the_data() {
    let img = fixture!("y2_mkyaffs2_be");
    let rec = 2112;
    let mut dump = vec![0xff; rec * 64];
    dump.extend_from_slice(&img[..rec * 5]);
    dump.resize(dump.len() + rec * 59, 0xff);
    dump.extend_from_slice(&img[rec * 5..]);
    dump.resize(dump.len() + rec * 64, 0xff);
    let layout = TagLayout::Yaffs2 { offset: 2 };
    let (mut fs, mut dev) = open(&dump, geometry(2048, 64, 2048, layout, BE, true));
    check_mini(&mut fs, &mut dev, true, 1100);
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(st.blocks_free, 64 + 59 + 64);
}

/// One flipped bit in the tags or in their ECC is corrected; two are not,
/// and the chunk is dropped as the driver would.
#[test]
fn tag_bit_errors() {
    let img = fixture!("y2_mkyaffs2image");
    let rec = 2112;
    // The first data chunk of usr/big.bin.
    let big = numbers(3125);
    let chunk = (0..img.len() / rec)
        .find(|i| img[i * rec..].starts_with(&big[..2048]))
        .unwrap();
    let tags = chunk * rec + 2048;
    for bit in [0usize, 37, 127, 130, 16 * 8 + 40, 27 * 8 + 7] {
        let mut bad = img.clone();
        bad[tags + bit / 8] ^= 1 << (bit % 8);
        let mut dev = MemoryBackend::from_bytes(bad);
        let fs = Yaffs::open(&mut dev).unwrap();
        assert_eq!(read(&fs, &mut dev, "/usr/big.bin"), big, "bit {bit}");
    }
    let mut bad = img.clone();
    bad[tags + 5] ^= 0x11;
    let mut dev = MemoryBackend::from_bytes(bad);
    let fs = Yaffs::open(&mut dev).unwrap();
    let got = read(&fs, &mut dev, "/usr/big.bin");
    assert_eq!(got.len(), big.len());
    assert_eq!(&got[..2048], &[0; 2048][..]);
    assert_eq!(&got[2048..], &big[2048..]);

    // YAFFS1: the 12-bit ECC inside the tags.
    let img = fixture!("y1_mkyaffsimage");
    let rec = 528;
    let chunk = (0..img.len() / rec)
        .find(|i| img[i * rec..].starts_with(&big[..512]))
        .unwrap();
    // Spare bytes 0..4, 6, 7, 11 and 12 hold the tags; like the driver,
    // only errors outside the ECC field itself are put right.
    for (byte, bit) in [
        (0usize, 0x04),
        (2, 0x40),
        (6, 0x01),
        (7, 0x10),
        (11, 0x01),
        (12, 0x80),
    ] {
        let mut bad = img.clone();
        bad[chunk * rec + 512 + byte] ^= bit;
        let mut dev = MemoryBackend::from_bytes(bad);
        let fs = Yaffs::open(&mut dev).unwrap();
        assert_eq!(read(&fs, &mut dev, "/usr/big.bin"), big, "byte {byte}");
    }
}

/// YAFFS1 deletion: a zeroed page status byte kills a chunk.
#[test]
fn yaffs1_deleted_chunks() {
    let img = fixture!("y1_mkyaffsimage");
    let rec = 528;
    let header = (0..img.len() / rec)
        .find(|i| img[i * rec + 10..].starts_with(b"hello.txt\0"))
        .unwrap();
    let mut gone = img.clone();
    gone[header * rec + 512 + 4] = 0;
    let mut dev = MemoryBackend::from_bytes(gone);
    let fs = Yaffs::open(&mut dev).unwrap();
    assert_eq!(
        names(&fs, &mut dev, "/etc"),
        ["empty", "init.d", "run-link"]
    );
    // Its data chunk is still there, now without a name.
    let lost = fs.list_path(&mut dev, "/lost+found").unwrap();
    assert_eq!(lost.len(), 1);
    assert!(lost[0].name.starts_with("obj"), "{}", lost[0].name);
    assert_eq!(
        read(&fs, &mut dev, &format!("/lost+found/{}", lost[0].name)),
        b"hello yaffs\n"
    );
}

/// Objects whose header is lost keep their data in lost+found; objects
/// whose directory is lost move there with their name.
#[test]
fn lost_and_found() {
    let img = fixture!("y2_mkyaffs2_be");
    let rec = 2112;
    let find = |name: &[u8]| {
        (0..img.len() / rec)
            .find(|i| img[i * rec + 10..].starts_with(name))
            .unwrap()
    };
    let mut bad = img.clone();
    let dir = find(b"dir\0");
    bad[dir * rec..(dir + 1) * rec].fill(0xff);
    let mut dev = MemoryBackend::from_bytes(bad);
    let fs = Yaffs::open(&mut dev).unwrap();
    assert_eq!(
        names(&fs, &mut dev, "/"),
        ["hello.txt", "link", "lost+found"]
    );
    let lost = names(&fs, &mut dev, "/lost+found");
    assert_eq!(lost.len(), 1);
    assert!(lost[0].starts_with("obj"));
    let inner = format!("/lost+found/{}", lost[0]);
    assert_eq!(names(&fs, &mut dev, &inner), ["data.bin", "hard", "tty"]);
    assert_eq!(
        read(&fs, &mut dev, &format!("{inner}/data.bin")),
        numbers(1100)
    );
    assert_eq!(
        read(&fs, &mut dev, &format!("{inner}/hard")),
        b"hello yaffs\n"
    );

    // With its header gone, the target of a hard link lives on by number.
    let (hello, hard) = (find(b"hello.txt\0"), find(b"hard\0"));
    let (target, link) = if img[hello * rec] == 0 && img[hello * rec + 3] == 1 {
        (hello, "/dir/hard")
    } else {
        (hard, "/hello.txt")
    };
    let mut bad = img.clone();
    bad[target * rec..(target + 1) * rec].fill(0xff);
    let mut dev = MemoryBackend::from_bytes(bad.clone());
    let fs = Yaffs::open(&mut dev).unwrap();
    assert_eq!(read(&fs, &mut dev, link), b"hello yaffs\n");
    assert_eq!(names(&fs, &mut dev, "/lost+found").len(), 1);

    // With its data gone as well, the link is listed but leads nowhere.
    let data = (0..img.len() / rec)
        .find(|i| img[i * rec..].starts_with(b"hello yaffs\n"))
        .unwrap();
    bad[data * rec..(data + 1) * rec].fill(0xff);
    let mut dev = MemoryBackend::from_bytes(bad);
    let fs = Yaffs::open(&mut dev).unwrap();
    let (dir, name) = link.rsplit_once('/').unwrap();
    let listed = fs.list_path(&mut dev, dir).unwrap();
    let entry = listed.iter().find(|e| e.name == name).unwrap();
    assert_eq!(entry.kind, EntryKind::Unknown);
    assert!(fs.open_file_reader(&mut dev, link).is_err());
    assert!(fs.lookup(&mut dev, link).is_err());
    assert!(names(&fs, &mut dev, "/lost+found").is_empty());
}

/// With the block size known, chunks whose sequence number differs from
/// their block's are stale, as in the driver.
#[test]
fn block_sequence_rule() {
    let img = fixture!("y2_scenario");
    let rec = 1088;
    let opts = Options {
        chunks_per_block: Some(16),
        ..Options::default()
    };
    let mut dev = MemoryBackend::from_bytes(img.clone());
    let mut fs = Yaffs::open_with(&mut dev, opts.clone()).unwrap();
    check_manifest(&mut fs, &mut dev, manifest!("y2_scenario"));

    // Give the newest copy of a churn.bin chunk a foreign sequence number.
    let want: Vec<u8> = (0..1024).map(|off| pat(144, off)).collect();
    let chunk = (0..img.len() / rec)
        .find(|i| img[i * rec..].starts_with(&want))
        .unwrap();
    assert_ne!(chunk % 16, 0);
    let mut bad = img.clone();
    let seq = u32::from_le_bytes(bad[chunk * rec + 1024..][..4].try_into().unwrap());
    bad[chunk * rec + 1024..][..4].copy_from_slice(&(seq + 1).to_le_bytes());
    let mut dev = MemoryBackend::from_bytes(bad);
    let opts = Options {
        tags_ecc: Some(false),
        ..opts
    };
    let fs = Yaffs::open_with(&mut dev, opts).unwrap();
    let got = read(&fs, &mut dev, "/churn.bin");
    assert_ne!(&got[..1024], &want[..]);
    assert_eq!(got.len(), 3 * 1024 + 7);
}

#[test]
fn probe_rejects_foreign_data() {
    let mut state = 0x1234_5678_u32;
    let mut noise = vec![0u8; 300_000];
    for b in &mut noise {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (state >> 24) as u8;
    }
    let counting: Vec<u8> = (0..300_000u32)
        .flat_map(|i| (i / 7).to_le_bytes())
        .collect();
    let mut tagged = vec![0xffu8; 2112 * 16];
    for rec in tagged.chunks_exact_mut(2112) {
        // Plausible tags over data that is no object header.
        rec[..2048].fill(0x41);
        rec[2048..2052].copy_from_slice(&0x1000u32.to_le_bytes());
        rec[2052..2056].copy_from_slice(&0x101u32.to_le_bytes());
        rec[2056..2064].fill(0);
    }
    for bytes in [
        Vec::new(),
        vec![0; 100],
        vec![0; 300_000],
        vec![0xff; 300_000],
        noise,
        counting,
        tagged,
        b"hsqs".repeat(100_000),
        fixture!("y2_mkyaffs2")[1..].to_vec(),
        fixture!("y1_mkyaffsimage")[..400].to_vec(),
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!yaffs::probe(&mut dev).unwrap());
    }
}

/// Exercise every read path; any outcome but a panic or hang is fine.
fn walk(fs: &mut Yaffs, dev: &mut MemoryBackend, path: &str, depth: u32, budget: &mut u32) {
    let Ok(entries) = fs.list_path(dev, path) else {
        return;
    };
    for e in entries {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let child = format!("{path}/{}", e.name);
        let _ = fs.lookup(dev, &child);
        let _ = fs.xattrs(dev, &child);
        match e.kind {
            EntryKind::Dir if depth < 8 => walk(fs, dev, &child, depth + 1, budget),
            EntryKind::Regular => {
                if let Ok(mut r) = fs.open_file_reader(dev, &child) {
                    let mut buf = [0; 4096];
                    let _ = r.read(&mut buf);
                    let _ = r.seek(SeekFrom::End(-1));
                    let _ = r.read(&mut buf);
                }
            }
            EntryKind::Symlink => {
                let _ = Yaffs::read_symlink(fs, dev, &child);
            }
            _ => {}
        }
    }
}

/// Open with `opts` (given in full, so the damage is parsed rather than
/// refused) and walk the result; every 1024th call also goes through
/// `probe` and auto-detection, which try tens of thousands of geometries.
fn exercise(img: Vec<u8>, opts: &Options) {
    static CALLS: AtomicU32 = AtomicU32::new(0);
    let auto = CALLS.fetch_add(1, Ordering::Relaxed).is_multiple_of(1024);
    let mut dev = MemoryBackend::from_bytes(img);
    let mut all = vec![opts.clone()];
    if auto {
        let _ = yaffs::probe(&mut dev);
        all.push(Options::default());
    }
    for opts in all {
        if let Ok(mut fs) = Yaffs::open_with(&mut dev, opts) {
            let _ = fs.statfs(&mut dev);
            let _ = fs.getattr(&mut dev, Path::new("/dir/../dir/data.bin"));
            walk(&mut fs, &mut dev, "", 0, &mut 500);
        }
    }
}

/// The small fixtures of each tag form, with the options that force the
/// damaged bytes to be parsed even when detection gives up.
fn robustness_cases() -> Vec<(Vec<u8>, Options)> {
    let opts = |chunk, spare, layout, order| Options {
        chunk_size: Some(chunk),
        spare_size: Some(spare),
        layout: Some(layout),
        byte_order: Some(order),
        ..Options::default()
    };
    vec![
        (
            fixture!("y1_mkyaffsimage_be"),
            opts(512, 16, TagLayout::Yaffs1Spare, BE),
        ),
        (
            fixture!("y1_mkyaffs2"),
            opts(512, 16, TagLayout::Yaffs1Packed { offset: 8 }, LE),
        ),
        (
            fixture!("y2_mkyaffs2_be"),
            opts(2048, 64, TagLayout::Yaffs2 { offset: 2 }, BE),
        ),
        (
            fixture!("y2_maker_inband"),
            opts(2048, 0, TagLayout::Yaffs2Inband, LE),
        ),
    ]
}

#[test]
fn truncated_images_never_panic() {
    for (img, opts) in robustness_cases() {
        for len in (0..img.len()).step_by(61) {
            exercise(img[..len].to_vec(), &opts);
        }
    }
    let img = fixture!("y2_scenario");
    for len in (0..img.len()).step_by(4099) {
        exercise(img[..len].to_vec(), &Options::default());
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    for (img, opts) in robustness_cases() {
        let chunk = opts.chunk_size.unwrap() as usize;
        let rec = chunk + opts.spare_size.unwrap() as usize;
        // Every byte of the tags (spare, or the inband tail) and of the
        // object headers, including the xattr area behind them.
        let positions = (0..img.len()).filter(|p| {
            let within = p % rec;
            let header = img[p - within..].get(..4).is_some_and(|t| {
                let ty = u32::from_le_bytes(t.try_into().unwrap());
                (1..=5).contains(&ty) || (1..=5).contains(&ty.swap_bytes())
            });
            within >= chunk - 16 || (header && (within < 600 || within.is_multiple_of(61)))
        });
        for pos in positions {
            let tags = pos % rec >= chunk - 16;
            let values = [img[pos] ^ 0x01, 0xff, 0x00, img[pos] ^ 0x80];
            for value in values.into_iter().take(if tags { 4 } else { 2 }) {
                let mut bad = img.clone();
                bad[pos] = value;
                exercise(bad, &opts);
            }
        }
        // Hostile words in every tag and header field.
        let fields = |p: &usize| {
            let within = p % rec;
            within >= chunk - 16
                || within < 12
                || (268..300).contains(&within)
                || (456..512).contains(&within)
        };
        for pos in (0..img.len() - 4).step_by(4).filter(fields) {
            for word in [0u32, 2, 0x8000_0001, 0xffff_fffe] {
                let mut bad = img.clone();
                bad[pos..pos + 4].copy_from_slice(&word.to_le_bytes());
                exercise(bad.clone(), &opts);
                bad[pos..pos + 4].copy_from_slice(&word.to_be_bytes());
                exercise(bad, &opts);
            }
        }
    }
    // The used filesystem: random damage anywhere.
    let img = fixture!("y2_scenario");
    let opts = Options {
        chunk_size: Some(1024),
        spare_size: Some(64),
        layout: Some(TagLayout::Yaffs2 { offset: 0 }),
        byte_order: Some(LE),
        tags_ecc: Some(false),
        ..Options::default()
    };
    let mut state = 0x9e37_79b9_u32;
    for _ in 0..600 {
        let mut bad = img.clone();
        for _ in 0..4 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let pos = (state >> 8) as usize % bad.len();
            bad[pos] ^= (state >> 24) as u8 | 1;
        }
        exercise(bad, &opts);
    }
}

/// Parent loops, self-parents and hard-link loops are broken up rather
/// than followed.
#[test]
fn loops_are_contained() {
    let img = fixture!("y2_mkyaffs2");
    let rec = 2112;
    let find = |name: &[u8]| {
        (0..img.len() / rec)
            .find(|i| img[i * rec + 10..].starts_with(name))
            .unwrap()
    };
    let id = |img: &[u8], chunk: usize| {
        u32::from_le_bytes(img[chunk * rec + 2048 + 6..][..4].try_into().unwrap())
    };
    // usr/share becomes the parent of usr: the two only contain each other.
    let (usr, share) = (find(b"usr\0"), find(b"share\0"));
    let mut bad = img.clone();
    let share_id = id(&img, share);
    bad[usr * rec + 4..][..4].copy_from_slice(&share_id.to_le_bytes());
    let mut dev = MemoryBackend::from_bytes(bad);
    let mut fs = Yaffs::open_with(
        &mut dev,
        Options {
            tags_ecc: Some(false),
            ..Options::default()
        },
    )
    .unwrap();
    assert!(!names(&fs, &mut dev, "/").contains(&"usr".to_string()));
    let lost = names(&fs, &mut dev, "/lost+found");
    assert_eq!(lost, ["usr"]);
    assert_eq!(
        names(&fs, &mut dev, "/lost+found/usr"),
        ["abs-link", "big.bin", "share", "zeros.bin"]
    );
    assert_eq!(
        read(&fs, &mut dev, "/lost+found/usr/big.bin"),
        numbers(3125)
    );
    assert!(fs.lookup(&mut dev, "/lost+found/usr/share/usr").is_err());
    walk(&mut fs, &mut dev, "", 0, &mut 10_000);
}

#[test]
fn read_through_the_filesystem_trait() {
    let img = fixture!("y2_mkyaffs2image");
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = yaffs::open(&mut dev).unwrap();
    let listed = fs.list(&mut dev, Path::new("/etc")).unwrap();
    assert_eq!(listed.len(), 4);
    let mut out = String::new();
    fs.read_file(&mut dev, Path::new("/etc/hello.txt"))
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(out, "hello yaffs\n");
    let mut handle = fs
        .open_file_ro(&mut dev, Path::new("/usr/big.bin"))
        .unwrap();
    assert_eq!(handle.len(), 25000);
    handle.seek(SeekFrom::Start(8)).unwrap();
    let mut line = [0; 8];
    handle.read_exact(&mut line).unwrap();
    assert_eq!(&line, b"0000001\n");
    drop(handle);
    assert_eq!(
        Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/etc/run-link")).unwrap(),
        Path::new("../bin/run.sh")
    );
    let attrs = fs.getattr(&mut dev, Path::new("/dev/sda")).unwrap();
    assert_eq!(attrs.kind, EntryKind::Block);
    assert!(
        fs.list_xattrs(&mut dev, Path::new("/etc"))
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        fs.remove(&mut dev, Path::new("/etc/hello.txt")),
        Err(Error::Immutable { .. })
    ));
    assert_eq!(dev.total_size(), 128 * 2112);
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = fstool::block::MemoryBackend::from_bytes(unrle(include_bytes!(
        "yaffs_y1_mkyaffsimage.img.rle"
    )));
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Yaffs);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "yaffs");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
