//! QNX Neutrino IFS reader tests against images written by `mkifs`.
//!
//! Fixtures come from `tests/qnx_ifs_mkfixtures.sh`, run in
//! `docker run --rm debian:trixie-slim`:
//!
//! * `mkifs` / `dumpifs`: bigunclemax/mkxfs @ c39802e107e4 (a Linux port of
//!   the openqnx `mkifs` sources), linked against Debian trixie's zlib
//!   1.3.1, liblzo2 2.10 and libucl 1.03. Used as a tool only.
//! * cross-check: `ifsdump` from jtang613/qnx_dumpers @ 68424a67efbc (MIT,
//!   an independent extractor) extracted every file of every image and the
//!   script compared them with the sources; its listings and `dumpifs -v`
//!   supplied the offsets, modes, owners and times asserted below.
//!
//! The images contain only generated text and bytes (the "startup
//! program" and the boot prefix are filler), so they carry no QNX code.
//!
//! ```text
//! qnx_ifs_le_{none,zlib,lzo,ucl}.ifs  [virtual=x86,prefixed compress=N]
//!     little-endian, 512-byte boot prefix in front of the startup header
//! qnx_ifs_be_{none,zlib,lzo,ucl}.ifs  [+bigendian virtual=ppcbe,plain compress=N]
//!     big-endian, startup header at offset 0
//! qnx_ifs_bare_{le,be}.ifs            no startup header, mount=/data/extra
//! ```
//!
//! The uncompressed ones are committed gzipped (`gzip -9n`); they are
//! mostly padding.
//!
//! No obtainable tool writes the following, so the tests derive them from
//! the fixtures above by patching bytes and recomputing the trailers:
//! character/block device entries (mkifs only emits FIFOs), hard links
//! (two entries on one offset), inode flag bits, v2 (SHA-512) startup and
//! image trailers, several images in one dump, and an unknown
//! compression method.

#![cfg(all(feature = "qnx-ifs", feature = "gzip", feature = "lzo"))]

use fstool::Error;
use fstool::block::MemoryBackend;
use fstool::compression::{self, Algo};
use fstool::fs::qnx_ifs::{self, Compression, Options, QnxIfs, ScriptCommand};
use fstool::fs::{EntryKind, Filesystem};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const LE_NONE: &[u8] = include_bytes!("qnx_ifs_le_none.ifs.gz");
const LE_ZLIB: &[u8] = include_bytes!("qnx_ifs_le_zlib.ifs");
const LE_LZO: &[u8] = include_bytes!("qnx_ifs_le_lzo.ifs");
const LE_UCL: &[u8] = include_bytes!("qnx_ifs_le_ucl.ifs");
const BE_NONE: &[u8] = include_bytes!("qnx_ifs_be_none.ifs.gz");
const BE_ZLIB: &[u8] = include_bytes!("qnx_ifs_be_zlib.ifs");
const BE_LZO: &[u8] = include_bytes!("qnx_ifs_be_lzo.ifs");
const BE_UCL: &[u8] = include_bytes!("qnx_ifs_be_ucl.ifs");
const BARE_LE: &[u8] = include_bytes!("qnx_ifs_bare_le.ifs.gz");
const BARE_BE: &[u8] = include_bytes!("qnx_ifs_bare_be.ifs.gz");

/// Startup header offset of the little-endian images (their boot prefix).
const PREFIX: usize = 0x200;
const STARTUP_SIZE: usize = 0x1040;
const BOOT: &str = "/proc/boot";

fn gunzip(gz: &[u8]) -> Vec<u8> {
    compression::decompress(Algo::Gzip, gz, 1 << 20).unwrap()
}

struct Case {
    name: &'static str,
    image: Vec<u8>,
    big: bool,
    method: Compression,
}

fn cases() -> Vec<Case> {
    let case = |name, image: Vec<u8>, big, method| Case {
        name,
        image,
        big,
        method,
    };
    vec![
        case("le_none", gunzip(LE_NONE), false, Compression::None),
        case("le_zlib", LE_ZLIB.to_vec(), false, Compression::Zlib),
        case("le_lzo", LE_LZO.to_vec(), false, Compression::Lzo),
        case("le_ucl", LE_UCL.to_vec(), false, Compression::Ucl),
        case("be_none", gunzip(BE_NONE), true, Compression::None),
        case("be_zlib", BE_ZLIB.to_vec(), true, Compression::Zlib),
        case("be_lzo", BE_LZO.to_vec(), true, Compression::Lzo),
        case("be_ucl", BE_UCL.to_vec(), true, Compression::Ucl),
    ]
}

fn open(bytes: &[u8]) -> (QnxIfs, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
    assert!(qnx_ifs::probe(&mut dev).unwrap());
    (QnxIfs::open(&mut dev).unwrap(), dev)
}

fn try_open(bytes: &[u8]) -> Result<QnxIfs, Error> {
    QnxIfs::open(&mut MemoryBackend::from_bytes(bytes.to_vec()))
}

fn names(fs: &QnxIfs, dev: &mut MemoryBackend, path: &str) -> Vec<String> {
    fs.list_path(dev, path)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect()
}

fn contents(fs: &QnxIfs, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn big_bin() -> Vec<u8> {
    (0..9000)
        .flat_map(|i| format!("{i:07}\n").into_bytes())
        .collect()
}

fn noise() -> Vec<u8> {
    let mut x = 1u32;
    (0..20000)
        .map(|_| {
            x = (x * 75 + 74) % 65537;
            x as u8
        })
        .collect()
}

fn startup_program() -> Vec<u8> {
    (0..300)
        .flat_map(|i| format!("startup-{i:04}\n").into_bytes())
        .collect()
}

fn long_name() -> String {
    "L".repeat(200)
}

const RUN_SH: &[u8] = b"#!/bin/sh\necho hi\n";

fn get32(img: &[u8], off: usize, big: bool) -> u32 {
    let w = img[off..off + 4].try_into().unwrap();
    if big {
        u32::from_be_bytes(w)
    } else {
        u32::from_le_bytes(w)
    }
}

fn put32(img: &mut [u8], off: usize, v: u32, big: bool) {
    let w = if big {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    };
    img[off..off + 4].copy_from_slice(&w);
}

fn sum(bytes: &[u8], big: bool) -> u32 {
    (0..bytes.len() / 4).fold(0u32, |s, i| s.wrapping_add(get32(bytes, i * 4, big)))
}

/// Rewrite the v1 trailer closing `img[start..start + len]`.
fn fix_trailer(img: &mut [u8], start: usize, len: usize, big: bool) {
    let body = sum(&img[start..start + len - 4], big);
    put32(img, start + len - 4, body.wrapping_neg(), big);
}

/// Offset of the `imagefs` header in an uncompressed image.
fn image_at(img: &[u8]) -> usize {
    img.windows(7).position(|w| w == b"imagefs").unwrap()
}

fn fix_image(img: &mut [u8], big: bool) {
    let at = image_at(img);
    let len = get32(img, at + 8, big) as usize;
    fix_trailer(img, at, len, big);
}

/// Offset of the dirent whose path is `path`; `path_at` is where that
/// dirent type keeps its path.
fn dirent(img: &[u8], path: &str, path_at: usize) -> usize {
    let needle = [path.as_bytes(), &[0]].concat();
    img.windows(needle.len()).position(|w| w == needle).unwrap() - path_at
}

#[test]
fn startup_and_image_headers() {
    for c in cases() {
        let (fs, mut dev) = open(&c.image);
        let offset = if c.big { 0 } else { PREFIX as u64 };
        let h = fs.startup_header().expect(c.name);
        assert_eq!(h.offset, offset, "{}", c.name);
        assert_eq!(h.big_endian, c.big);
        assert_eq!(h.version, 1);
        assert_eq!(h.header_size, 256);
        assert_eq!(h.machine, if c.big { 20 } else { 3 });
        assert_eq!(h.startup_vaddr, 0x40_1000);
        assert_eq!(h.image_paddr, 0x40_0000 + offset as u32);
        assert_eq!(h.startup_size as usize, STARTUP_SIZE);
        assert_eq!(h.preboot_size as u64, offset);
        assert_eq!(h.stored_size as u64, c.image.len() as u64 - offset);
        assert_eq!(h.addr_off, 0);
        assert!(!h.trailer_v2());
        let flags = (c.big as u8) << 1 | 1 | (c.method as u8) << 2;
        assert_eq!(h.flags1, flags, "{}", c.name);
        assert_eq!(fs.compression(), c.method);
        assert_eq!(
            fs.startup(&mut dev).unwrap().unwrap(),
            startup_program(),
            "{}",
            c.name
        );

        let ih = fs.image_header();
        assert_eq!(ih.big_endian(), c.big);
        assert_eq!(ih.flags, qnx_ifs::IMAGE_FLAGS_INO_BITS | c.big as u8);
        assert_eq!(ih.image_size, h.imagefs_size);
        assert_eq!(ih.dir_offset, 0x5c);
        assert_eq!(ih.hdr_dir_size, 0x5c + 0x428);
        assert_eq!(ih.script_ino, 2);
        assert_eq!(ih.boot_ino, [0; 4]);
        assert_eq!(ih.chain_paddr, 0);
        assert_eq!(fs.mount_point(), "/");
        assert_eq!(
            fs.image_offset(),
            (c.method == Compression::None).then_some(offset + STARTUP_SIZE as u64)
        );
        assert!(fs.boot_paths().is_empty());

        let mut fs = fs;
        let st = fs.statfs(&mut dev).unwrap();
        assert_eq!(st.block_size, 4096);
        assert_eq!(st.blocks, u64::from(h_size(&fs)).div_ceil(4096));
        assert_eq!(st.blocks_free, 0);
    }
}

fn h_size(fs: &QnxIfs) -> u32 {
    fs.image_header().image_size
}

#[test]
fn listings() {
    let long = long_name();
    for c in cases() {
        let (fs, mut dev) = open(&c.image);
        let dev = &mut dev;
        assert_eq!(names(&fs, dev, "/"), ["proc"], "{}", c.name);
        assert_eq!(names(&fs, dev, ""), ["proc"]);
        assert_eq!(names(&fs, dev, "/proc"), ["boot"]);
        assert_eq!(
            names(&fs, dev, BOOT),
            [
                ".script", "a", "abs-link", "bin", "dev", "emptydir", "etc", "run.sh", "usr"
            ]
        );
        assert_eq!(
            names(&fs, dev, "/proc/boot/etc"),
            ["deep", "empty", "hello.txt", "noise.bin", "run-link"]
        );
        assert_eq!(names(&fs, dev, "proc/boot/etc/deep"), ["deeper"]);
        assert_eq!(names(&fs, dev, "proc/boot/etc/deep/deeper"), ["big.bin"]);
        assert_eq!(names(&fs, dev, "/proc/boot/emptydir"), [] as [&str; 0]);
        assert_eq!(names(&fs, dev, "/proc/boot/usr/share"), [long.as_str()]);
        assert_eq!(names(&fs, dev, "/proc/boot/a/b/c/d/e/f/g/h"), ["leaf.txt"]);
        // `.` and `..` resolve but are never listed.
        assert_eq!(
            names(&fs, dev, "/proc/boot/etc/./deep/../../bin"),
            ["run-copy"]
        );
        assert_eq!(names(&fs, dev, "/../.."), ["proc"]);

        let etc = fs.list_path(dev, "/proc/boot/etc").unwrap();
        let kinds: Vec<_> = etc.iter().map(|e| (e.kind, e.size, e.inode)).collect();
        assert_eq!(
            kinds,
            [
                (EntryKind::Dir, 0, 0),
                (EntryKind::Regular, 0, 7),
                (EntryKind::Regular, 10, 6),
                (EntryKind::Regular, 20000, 10),
                (EntryKind::Symlink, 0, 14),
            ]
        );
        assert!(fs.list_path(dev, "/proc/boot/run.sh").is_err());
        assert!(fs.list_path(dev, "/proc/boot/missing").is_err());
        assert!(fs.list_path(dev, "/proc/boot/run.sh/x").is_err());
    }
}

#[test]
fn file_contents() {
    let long = format!("/proc/boot/usr/share/{}", long_name());
    for c in cases() {
        let (fs, mut dev) = open(&c.image);
        let dev = &mut dev;
        assert_eq!(
            contents(&fs, dev, "/proc/boot/etc/hello.txt"),
            b"hello ifs\n",
            "{}",
            c.name
        );
        assert_eq!(contents(&fs, dev, "/proc/boot/etc/empty"), b"");
        assert_eq!(contents(&fs, dev, "/proc/boot/run.sh"), RUN_SH);
        assert_eq!(contents(&fs, dev, "/proc/boot/bin/run-copy"), RUN_SH);
        assert_eq!(contents(&fs, dev, &long), b"long name\n");
        assert_eq!(
            contents(&fs, dev, "/proc/boot/a/b/c/d/e/f/g/h/leaf.txt"),
            b"deep file\n"
        );
        // Spans two 64 KiB compression blocks.
        assert!(contents(&fs, dev, "/proc/boot/etc/deep/deeper/big.bin") == big_bin());
        // Incompressible: stored by the block compressors as literals.
        assert!(contents(&fs, dev, "/proc/boot/etc/noise.bin") == noise());

        let big = big_bin();
        let mut r = fs
            .open_file_reader(dev, "/proc/boot/etc/deep/deeper/big.bin")
            .unwrap();
        assert_eq!(fstool::fs::FileReadHandle::len(&r), 72000);
        let mut buf = [0; 16];
        r.seek(SeekFrom::Start(65530)).unwrap();
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf, big[65530..65546]);
        r.seek(SeekFrom::End(-8)).unwrap();
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, b"0008999\n");
        r.seek(SeekFrom::Start(1 << 40)).unwrap();
        assert_eq!(r.read(&mut buf).unwrap(), 0);
        assert!(r.seek(SeekFrom::Current(-(1 << 41))).is_err());

        assert!(fs.open_file_reader(dev, "/proc/boot/etc").is_err());
        assert!(fs.open_file_reader(dev, "/proc/boot/abs-link").is_err());
        assert!(fs.open_file_reader(dev, "/proc/boot/nope").is_err());
    }
}

#[test]
fn attributes_symlinks_and_special_files() {
    for c in cases() {
        let (mut fs, mut dev) = open(&c.image);
        let dev = &mut dev;
        let mut attr = |p: &str| fs.getattr(dev, Path::new(p)).unwrap();

        let a = attr("/proc/boot/etc/hello.txt");
        assert_eq!(
            (a.kind, a.mode, a.uid, a.gid, a.size, a.nlink, a.inode),
            (EntryKind::Regular, 0o644, 200, 100, 10, 1, 6),
            "{}",
            c.name
        );
        assert_eq!(
            (a.mtime, a.atime, a.ctime),
            (1600000000, 1600000000, 1600000000)
        );
        assert_eq!(a.blocks, 1);
        assert_eq!(a.rdev, 0);

        // mkifs marks executables sticky.
        let a = attr("/proc/boot/run.sh");
        assert_eq!((a.mode, a.mtime, a.inode), (0o1755, 1600000002, 8));
        let a = attr("/proc/boot/etc/empty");
        assert_eq!((a.mode, a.size, a.nlink, a.blocks), (0o600, 0, 1, 0));
        let a = attr("/proc/boot/etc/deep/deeper/big.bin");
        assert_eq!((a.mode, a.size, a.blocks, a.nlink), (0o444, 72000, 141, 1));

        // Directories with a dirent keep its attributes.
        let a = attr("/proc/boot/etc");
        assert_eq!(
            (a.kind, a.mode, a.uid, a.gid, a.mtime, a.inode, a.nlink),
            (EntryKind::Dir, 0o755, 0, 0, 1700000000, 3, 3)
        );
        let a = attr("/proc/boot/etc/deep/deeper");
        assert_eq!(
            (a.mode, a.uid, a.gid, a.mtime, a.inode, a.nlink),
            (0o700, 8, 7, 1700000001, 4, 2)
        );
        let a = attr("/proc/boot/emptydir");
        assert_eq!((a.mode, a.mtime, a.inode), (0o755, 1700000002, 5));
        // The root dirent.
        let a = attr("/");
        assert_eq!(
            (a.kind, a.mode, a.inode, a.nlink),
            (EntryKind::Dir, 0o755, 1, 3)
        );
        // Directories that exist only as a path prefix.
        for p in [
            "/proc",
            "/proc/boot",
            "/proc/boot/etc/deep",
            "/proc/boot/dev",
        ] {
            let a = attr(p);
            assert_eq!(
                (a.kind, a.mode, a.uid, a.gid, a.mtime, a.inode),
                (EntryKind::Dir, 0o755, 0, 0, 0, 0),
                "{p}"
            );
        }
        assert_eq!(attr("/proc/boot").nlink, 2 + 6);

        let a = attr("/proc/boot/abs-link");
        assert_eq!(
            (a.kind, a.mode, a.uid, a.gid, a.size, a.mtime, a.inode),
            (EntryKind::Symlink, 0o1777, 5, 6, 16, 1600000009, 15)
        );
        let a = attr("/proc/boot/dev/fifo");
        assert_eq!(
            (a.kind, a.mode, a.size, a.rdev, a.mtime, a.inode),
            (EntryKind::Fifo, 0o622, 0, 0, 1600000010, 16)
        );

        assert_eq!(
            fs.read_symlink(dev, "/proc/boot/abs-link").unwrap(),
            "/absolute/target"
        );
        assert_eq!(
            fs.read_symlink(dev, "/proc/boot/etc/run-link").unwrap(),
            "../run.sh"
        );
        assert!(fs.read_symlink(dev, "/proc/boot/run.sh").is_err());
        assert_eq!(fs.inode_flags("/proc/boot/run.sh").unwrap(), 0);
    }
}

#[test]
fn boot_script() {
    for c in cases() {
        let (fs, mut dev) = open(&c.image);
        assert_eq!(fs.boot_script_path().as_deref(), Some("/proc/boot/.script"));
        let raw = fs.boot_script(&mut dev).unwrap().unwrap();
        assert_eq!(raw.len(), 0xcc, "{}", c.name);
        assert_eq!(raw, contents(&fs, &mut dev, "/proc/boot/.script"));
        let s = |s: &str| s.to_string();
        assert_eq!(
            qnx_ifs::parse_script(&raw),
            [
                ScriptCommand::DisplayMsg(s("fstool test image\n")),
                ScriptCommand::ProcmgrSymlink {
                    src: s("../../proc/boot/libc.so.3"),
                    dest: s("/usr/lib/ldqnx.so.2"),
                },
                ScriptCommand::External {
                    command: s("run.sh"),
                    args: vec![s("run.sh"), s("-a"), s("two words")],
                    env: vec![],
                    cpu: 0,
                    flags: 0x20 | 0x04,
                    extsched: [0, 0],
                    policy: 1,
                    priority: 20,
                },
                ScriptCommand::Waitfor {
                    path: s("/dev/console"),
                    checks: 30,
                },
                ScriptCommand::Reopen {
                    path: s("/dev/console"),
                    checks: 50,
                },
                ScriptCommand::External {
                    command: s("run.sh"),
                    args: vec![s("run.sh")],
                    env: vec![s("PATH=/proc/boot")],
                    cpu: 0,
                    flags: 0x02,
                    extsched: [0, 0],
                    policy: 0,
                    priority: 0,
                },
            ],
            "{}",
            c.name
        );
    }
    // Damaged scripts decode as far as they are intact.
    assert_eq!(qnx_ifs::parse_script(&[]), []);
    assert_eq!(qnx_ifs::parse_script(&[3, 0, 0, 0]), []);
    assert_eq!(qnx_ifs::parse_script(&[200, 0, 3, 0, b'x']), []);
    assert_eq!(
        qnx_ifs::parse_script(&[6, 0, 9, 0, 1, 2, 4, 0, 0, 0]),
        [
            ScriptCommand::Unknown {
                kind: 9,
                data: vec![1, 2]
            },
            ScriptCommand::External {
                command: String::new(),
                args: vec![],
                env: vec![],
                cpu: 0,
                flags: 0,
                extsched: [0, 0],
                policy: 0,
                priority: 0,
            },
        ]
    );
}

#[test]
fn bare_imagefs_without_startup() {
    for (gz, big) in [(BARE_LE, false), (BARE_BE, true)] {
        let img = gunzip(gz);
        let (mut fs, mut dev) = open(&img);
        assert!(fs.startup_header().is_none());
        assert!(fs.startup(&mut dev).unwrap().is_none());
        assert!(fs.boot_script(&mut dev).unwrap().is_none());
        assert!(fs.boot_script_path().is_none());
        assert_eq!(fs.compression(), Compression::None);
        assert_eq!(fs.mount_point(), "/data/extra");
        assert_eq!(fs.image_offset(), Some(0));
        assert_eq!(fs.image_header().big_endian(), big);
        assert_eq!(fs.image_header().image_size as usize, img.len());
        assert_eq!(names(&fs, &mut dev, "/"), ["run.sh", "sub"]);
        assert_eq!(names(&fs, &mut dev, "/sub"), ["hello.txt", "link"]);
        assert_eq!(contents(&fs, &mut dev, "/run.sh"), RUN_SH);
        assert_eq!(contents(&fs, &mut dev, "sub/hello.txt"), b"hello ifs\n");
        assert_eq!(fs.read_symlink(&mut dev, "/sub/link").unwrap(), "hello.txt");
        let a = fs.getattr(&mut dev, Path::new("/run.sh")).unwrap();
        assert_eq!(
            (a.mode, a.uid, a.gid, a.mtime, a.inode),
            (0o1755, 1, 2, 1600000020, 2)
        );
        assert_eq!(
            qnx_ifs::images(&mut dev, qnx_ifs::DEFAULT_SCAN_LIMIT).unwrap(),
            [qnx_ifs::ImageInfo {
                offset: 0,
                len: img.len() as u64,
                bootable: false
            }]
        );
    }
}

#[test]
fn device_nodes_hard_links_and_inode_flags() {
    for (gz, big) in [(LE_NONE, false), (BE_NONE, true)] {
        let mut img = gunzip(gz);
        // mkifs writes FIFOs only: turn the FIFO into a character device
        // (major 5, minor 0x123) and a symlink-free copy into a block one.
        let fifo = dirent(&img, "proc/boot/dev/fifo", 32);
        assert_eq!(get32(&img, fifo + 8, big), 0x1000 | 0o622);
        put32(&mut img, fifo + 8, 0x2000 | 0o660, big);
        put32(&mut img, fifo + 28, 5 << 10 | 0x123, big);
        // Hard link: point run-copy at run.sh's body.
        let run = dirent(&img, "proc/boot/run.sh", 32);
        let copy = dirent(&img, "proc/boot/bin/run-copy", 32);
        let body = get32(&img, run + 24, big);
        assert_ne!(get32(&img, copy + 24, big), body);
        put32(&mut img, copy + 24, body, big);
        // Inode flag bits on hello.txt.
        let hello = dirent(&img, "proc/boot/etc/hello.txt", 32);
        put32(&mut img, hello + 4, 6 | 0xa000_0000, big);
        assert!(try_open(&img).is_err(), "stale image checksum");
        fix_image(&mut img, big);

        let (mut fs, mut dev) = open(&img);
        let a = fs
            .getattr(&mut dev, Path::new("/proc/boot/dev/fifo"))
            .unwrap();
        assert_eq!((a.kind, a.mode), (EntryKind::Char, 0o660));
        // Linux dev_t layout: major 5, minor 0x123.
        assert_eq!(a.rdev, 5 << 8 | 0x23 | 0x100 << 12);

        let a = fs
            .getattr(&mut dev, Path::new("/proc/boot/run.sh"))
            .unwrap();
        let b = fs
            .getattr(&mut dev, Path::new("/proc/boot/bin/run-copy"))
            .unwrap();
        assert_eq!((a.nlink, b.nlink), (2, 2));
        assert_eq!(a.inode, b.inode);
        assert_eq!(contents(&fs, &mut dev, "/proc/boot/bin/run-copy"), RUN_SH);
        // Empty files share an offset with their neighbour without being links.
        let e = fs
            .getattr(&mut dev, Path::new("/proc/boot/etc/empty"))
            .unwrap();
        assert_eq!(e.nlink, 1);

        let a = fs
            .getattr(&mut dev, Path::new("/proc/boot/etc/hello.txt"))
            .unwrap();
        assert_eq!(a.inode, 6);
        assert_eq!(
            fs.inode_flags("/proc/boot/etc/hello.txt").unwrap(),
            qnx_ifs::INO_PROCESSED_ELF | qnx_ifs::INO_BOOTSTRAP_EXE
        );

        // Block device; and an entry with inode 0 is skipped.
        put32(&mut img, fifo + 8, 0x6000 | 0o600, big);
        put32(&mut img, hello + 4, 0, big);
        fix_image(&mut img, big);
        let (mut fs, mut dev) = open(&img);
        let a = fs
            .getattr(&mut dev, Path::new("/proc/boot/dev/fifo"))
            .unwrap();
        assert_eq!(a.kind, EntryKind::Block);
        assert_eq!(
            names(&fs, &mut dev, "/proc/boot/etc"),
            ["deep", "empty", "noise.bin", "run-link"]
        );
    }
}

/// Turn the trailer closing `img[start..start + len]` into a v2 trailer
/// (SHA-512, checksum), growing the image by 64 bytes. `span` selects
/// whether the checksum also covers the digest.
fn make_v2(img: &mut Vec<u8>, start: usize, len: usize, big: bool, span: bool) {
    let at = start + len - 4;
    let digest = purecrypto::hash::sha512(&img[start..at]);
    let mut s = sum(&img[start..at], big);
    if span {
        s = s.wrapping_add(sum(&digest, big));
    }
    put32(img, at, s.wrapping_neg(), big);
    img.splice(at..at, digest);
}

#[test]
fn trailer_v2() {
    for (gz, big) in [(LE_NONE, false), (BE_NONE, true)] {
        for span in [false, true] {
            let mut img = gunzip(gz);
            let start = if big { 0 } else { PREFIX };
            let fs_at = image_at(&img);
            let fs_len = get32(&img, fs_at + 8, big) as usize;
            // Image trailer: flag 0x10, image_size grows by the digest.
            img[fs_at + 7] |= qnx_ifs::IMAGE_FLAGS_TRAILER_V2;
            put32(&mut img, fs_at + 8, fs_len as u32 + 64, big);
            make_v2(&mut img, fs_at, fs_len, big, span);
            // Startup trailer: flag 0x20, both sizes grow, and QNX 8's
            // addr_off replaces the last two reserved words.
            img[start + 6] |= qnx_ifs::STARTUP_FLAGS1_TRAILER_V2;
            put32(&mut img, start + 32, STARTUP_SIZE as u32 + 64, big);
            let stored = get32(&img, start + 36, big);
            put32(&mut img, start + 36, stored + 128, big);
            let (lo, hi) = if big { (60, 56) } else { (56, 60) };
            put32(&mut img, start + lo, 0x8000_0000, big);
            put32(&mut img, start + hi, 0xffff_ff80, big);
            make_v2(&mut img, start, STARTUP_SIZE, big, span);

            let (fs, mut dev) = open(&img);
            let h = fs.startup_header().unwrap();
            assert!(h.trailer_v2());
            assert_eq!(h.addr_off, 0xffff_ff80_8000_0000);
            assert!(fs.image_header().trailer_v2());
            assert_eq!(fs.startup(&mut dev).unwrap().unwrap(), startup_program());
            assert!(contents(&fs, &mut dev, "/proc/boot/etc/noise.bin") == noise());
            assert_eq!(
                contents(&fs, &mut dev, "/proc/boot/etc/hello.txt"),
                b"hello ifs\n"
            );

            // A byte of the startup digest, of the image digest, of the
            // image body and of the image checksum.
            let fs_at = image_at(&img);
            let end = img.len();
            for at in [start + STARTUP_SIZE, end - 60, fs_at + 0x2000, end - 1] {
                let mut bad = img.clone();
                bad[at] ^= 0x40;
                assert!(
                    matches!(try_open(&bad), Err(Error::InvalidImage(_))),
                    "flip at {at:#x}"
                );
            }
        }
    }
}

#[test]
fn checksums_are_verified() {
    let lenient = Options {
        verify_checksums: false,
        ..Options::default()
    };
    for c in cases() {
        let start = if c.big { 0 } else { PREFIX };
        // In the startup program, in the startup trailer, and in the
        // stored image (file data when stored as is, compressed bytes
        // or their trailer otherwise).
        let n = c.image.len();
        for at in [
            start + 0x180,
            start + STARTUP_SIZE - 2,
            start + STARTUP_SIZE + 0x3000,
            n - 3,
        ] {
            let mut bad = c.image.clone();
            bad[at] ^= 0x01;
            assert!(
                matches!(try_open(&bad), Err(Error::InvalidImage(_))),
                "{} flip at {at:#x}",
                c.name
            );
        }
        // Damage outside the structures the reader needs is tolerated on
        // request.
        let mut bad = c.image.clone();
        bad[start + 0x180] ^= 0x01;
        let mut dev = MemoryBackend::from_bytes(bad);
        let fs = QnxIfs::open_with(&mut dev, lenient.clone()).unwrap();
        assert_eq!(
            contents(&fs, &mut dev, "/proc/boot/etc/hello.txt"),
            b"hello ifs\n"
        );
    }
}

#[test]
fn unknown_compression_method_is_unsupported() {
    let mut img = LE_UCL.to_vec();
    // Method 4: not one of mkifs's zlib / LZO / UCL.
    img[PREFIX + 6] = (img[PREFIX + 6] & !0x1c) | 0x10;
    fix_trailer(&mut img, PREFIX, STARTUP_SIZE, false);
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(qnx_ifs::probe(&mut dev).unwrap());
    match QnxIfs::open(&mut dev) {
        Err(Error::Unsupported(m)) => assert!(m.contains("compression method 4"), "{m}"),
        other => panic!("expected Unsupported, got {:?}", other.err()),
    }
}

#[test]
fn several_images_in_one_dump() {
    let (ucl, bare, be) = (LE_UCL.to_vec(), gunzip(BARE_BE), gunzip(BE_NONE));
    let mut dump = ucl.clone();
    dump.resize(dump.len().next_multiple_of(0x1000) + 0x3000, 0xff);
    let bare_at = dump.len();
    dump.extend_from_slice(&bare);
    dump.extend_from_slice(&[0; 0x123]);
    let be_at = dump.len();
    dump.extend_from_slice(&be);
    dump.extend_from_slice(&[0xff; 0x800]);

    let mut dev = MemoryBackend::from_bytes(dump);
    let info = |offset: usize, len: usize, bootable| qnx_ifs::ImageInfo {
        offset: offset as u64,
        len: len as u64,
        bootable,
    };
    assert_eq!(
        qnx_ifs::images(&mut dev, qnx_ifs::DEFAULT_SCAN_LIMIT).unwrap(),
        [
            info(PREFIX, ucl.len() - PREFIX, true),
            info(bare_at, bare.len(), false),
            info(be_at, be.len(), true),
        ]
    );
    let pick = |dev: &mut MemoryBackend, image| {
        QnxIfs::open_with(
            dev,
            Options {
                image,
                ..Options::default()
            },
        )
    };
    let fs = pick(&mut dev, 0).unwrap();
    assert_eq!(fs.compression(), Compression::Ucl);
    assert!(contents(&fs, &mut dev, "/proc/boot/etc/noise.bin") == noise());

    let fs = pick(&mut dev, 1).unwrap();
    assert_eq!(fs.mount_point(), "/data/extra");
    assert_eq!(fs.image_offset(), Some(bare_at as u64));
    assert_eq!(contents(&fs, &mut dev, "/sub/hello.txt"), b"hello ifs\n");

    let fs = pick(&mut dev, 2).unwrap();
    assert_eq!(fs.startup_header().unwrap().offset, be_at as u64);
    assert!(fs.startup_header().unwrap().big_endian);
    assert!(contents(&fs, &mut dev, "/proc/boot/etc/deep/deeper/big.bin") == big_bin());

    assert!(matches!(pick(&mut dev, 3), Err(Error::InvalidArgument(_))));
    // A gap wider than the scan limit hides what follows it.
    assert_eq!(qnx_ifs::images(&mut dev, 0x1000).unwrap().len(), 1);
}

#[test]
fn probe_scan_is_bounded() {
    // Foreign and short data.
    for data in [vec![], vec![0; 3], vec![0; 4096], b"imagefs".to_vec()] {
        let mut dev = MemoryBackend::from_bytes(data);
        assert!(!qnx_ifs::probe(&mut dev).unwrap());
        assert!(QnxIfs::open(&mut dev).is_err());
    }
    // A stray signature that is not a header.
    let mut stray = vec![0x55; 8192];
    stray[100..104].copy_from_slice(&[0xeb, 0x7e, 0xff, 0x00]);
    stray[5000..5007].copy_from_slice(b"imagefs");
    assert!(!qnx_ifs::probe(&mut MemoryBackend::from_bytes(stray)).unwrap());

    // A header at an odd offset just inside the limit is found, one
    // straddling a scan step too; one beyond the limit is not.
    let limit = qnx_ifs::DEFAULT_SCAN_LIMIT as usize;
    for (pad, found) in [
        (limit - 1, true),
        (64 * 1024 - 2, true),
        (3 * 64 * 1024 - 5, true),
        (limit, false),
        (limit + 77, false),
    ] {
        for image in [BE_UCL.to_vec(), gunzip(BARE_LE)] {
            let mut data = vec![0xa5; pad];
            data.extend_from_slice(&image);
            let mut dev = MemoryBackend::from_bytes(data);
            assert_eq!(qnx_ifs::probe(&mut dev).unwrap(), found, "pad {pad}");
            assert_eq!(QnxIfs::open(&mut dev).is_ok(), found, "pad {pad}");
            // The caller may widen the search.
            let wide = Options {
                scan_limit: u64::MAX,
                ..Options::default()
            };
            let fs = QnxIfs::open_with(&mut dev, wide).unwrap();
            assert_eq!(
                names(&fs, &mut dev, "/").len(),
                if fs.startup_header().is_some() { 1 } else { 2 }
            );
        }
    }
}

#[test]
fn filesystem_trait() {
    let (mut fs, mut dev) = open(LE_ZLIB);
    let list = fs.list(&mut dev, Path::new("/proc/boot/bin")).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "run-copy");
    let mut out = Vec::new();
    fs.read_file(&mut dev, Path::new("/proc/boot/run.sh"))
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, RUN_SH);
    let mut h = fs
        .open_file_ro(&mut dev, Path::new("/proc/boot/etc/hello.txt"))
        .unwrap();
    assert_eq!(h.len(), 10);
    h.seek(SeekFrom::Start(6)).unwrap();
    out.clear();
    h.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"ifs\n");
    drop(h);
    assert_eq!(
        Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/proc/boot/etc/run-link")).unwrap(),
        Path::new("../run.sh")
    );
    assert!(matches!(
        fs.remove(&mut dev, Path::new("/proc/boot/run.sh")),
        Err(Error::Immutable { .. })
    ));
}

/// Read everything an opened image offers; nothing may panic.
fn walk(fs: &QnxIfs, dev: &mut MemoryBackend) {
    let _ = fs.startup(dev);
    let _ = fs
        .boot_script(dev)
        .map(|s| s.map(|s| qnx_ifs::parse_script(&s)));
    let _ = fs.boot_paths();
    let _ = fs.boot_script_path();
    let mut stack = vec![String::from("/")];
    let mut seen = 0;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs.list_path(dev, &dir) else {
            continue;
        };
        for e in entries {
            seen += 1;
            assert!(seen < 100_000, "runaway listing");
            let path = format!("{dir}/{}", e.name);
            match e.kind {
                EntryKind::Dir => stack.push(path),
                EntryKind::Regular => {
                    if let Ok(mut r) = fs.open_file_reader(dev, &path) {
                        let mut out = Vec::new();
                        let _ = r.read_to_end(&mut out);
                    }
                }
                EntryKind::Symlink => {
                    let _ = fs.read_symlink(dev, &path);
                }
                _ => {}
            }
        }
    }
}

fn poke(bytes: Vec<u8>) {
    for verify in [true, false] {
        let mut dev = MemoryBackend::from_bytes(bytes.clone());
        let _ = qnx_ifs::probe(&mut dev);
        let _ = qnx_ifs::images(&mut dev, qnx_ifs::DEFAULT_SCAN_LIMIT);
        let options = Options {
            verify_checksums: verify,
            ..Options::default()
        };
        if let Ok(fs) = QnxIfs::open_with(&mut dev, options) {
            walk(&fs, &mut dev);
        }
    }
}

#[test]
fn truncated_images_never_panic() {
    for image in [
        gunzip(LE_NONE),
        BE_UCL.to_vec(),
        LE_LZO.to_vec(),
        BE_ZLIB.to_vec(),
        gunzip(BARE_LE),
    ] {
        let n = image.len();
        let cuts = (0..0x1800)
            .step_by(37)
            .chain((0x1800..n).step_by(n / 61))
            .chain(n.saturating_sub(70)..n);
        for cut in cuts {
            poke(image[..cut.min(n)].to_vec());
        }
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    // Startup header, image header and the whole dirent table of the
    // uncompressed images; with verification off the reader has to cope
    // with every one of these on its own.
    for (image, big) in [(gunzip(LE_NONE), false), (gunzip(BE_NONE), true)] {
        let start = if big { 0 } else { PREFIX };
        let fs_at = image_at(&image);
        let spans = (start..start + 64).chain(fs_at..fs_at + 0x5c + 0x428 + 8);
        for at in spans {
            for value in [0x00, 0xff, image[at] ^ 0x01, image[at] ^ 0x80] {
                let mut bad = image.clone();
                bad[at] = value;
                poke(bad);
            }
        }
    }
    // Compressed streams: the block lengths and the first bytes of every
    // method, then bytes spread over the whole payload.
    for image in [LE_ZLIB, BE_LZO, LE_UCL, BE_UCL] {
        let big = image[0] == 0;
        let start = if big { 0 } else { PREFIX } + STARTUP_SIZE;
        let n = image.len();
        for at in (start..start + 96).chain((start..n).step_by(n / 150)) {
            for value in [0x00, 0xff, image[at] ^ 0x10] {
                let mut bad = image.to_vec();
                bad[at] = value;
                poke(bad);
            }
        }
    }
    // The decompressed image of a compressed fixture, rebuilt as an
    // uncompressed dump with a lying startup header.
    let mut liar = LE_UCL.to_vec();
    for (at, v) in [
        (32, 0xffff_fff0u32),
        (36, 0xffff_ffff),
        (44, 0xffff_ffff),
        (44, 16),
    ] {
        let mut bad = liar.clone();
        put32(&mut bad, PREFIX + at, v, false);
        poke(bad);
    }
    liar.truncate(PREFIX + 256);
    poke(liar);
}

#[test]
fn imagefs_not_adjacent_to_the_startup() {
    // `dumpifs` searches for the image header from the end of the
    // startup; so does the reader, within the stored image.
    let mut img = gunzip(LE_NONE);
    let at = PREFIX + STARTUP_SIZE;
    img.splice(at..at, [0u8; 24]);
    let stored = get32(&img, PREFIX + 36, false);
    put32(&mut img, PREFIX + 36, stored + 24, false);
    fix_trailer(&mut img, PREFIX, STARTUP_SIZE, false);
    let (fs, mut dev) = open(&img);
    assert_eq!(fs.image_offset(), Some(at as u64 + 24));
    assert!(contents(&fs, &mut dev, "/proc/boot/etc/noise.bin") == noise());
    // With nothing where the image should be, the open fails.
    let n = img.len();
    img[at + 24..n].fill(0);
    assert!(matches!(try_open(&img), Err(Error::InvalidImage(_))));
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev =
        fstool::block::MemoryBackend::from_bytes(include_bytes!("qnx_ifs_le_zlib.ifs").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::QnxIfs);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "qnx-ifs");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
