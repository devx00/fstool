//! Debian package reader tests.
//!
//! Fixtures come from `tests/deb_mkfixtures.sh`, run in
//! `docker run --rm debian:trixie-slim` (dpkg-deb 1.22.22, bzip2 1.0.8,
//! xz 5.8.1); see the script for the exact commands:
//!
//! * `deb_none.deb`, `deb_gzip.deb`, `deb_xz.deb`, `deb_zstd.deb`:
//!   `dpkg-deb -Z{none,gzip,xz,zstd} -b pkg`.
//! * `deb_old.deb`: `dpkg-deb --deb-format=0.939000 -b pkg`.
//! * `deb_bz2.deb`, `deb_lzma.deb`: dpkg-deb refuses to build these since
//!   1.18 (it still reads them), so dpkg-deb's own control and data
//!   tarballs are recompressed with `bzip2 -9` / `xz --format=lzma` and
//!   wrapped in a hand-written `ar`; `dpkg-deb -c` accepts both.
//! * `deb_extra.deb`: the gzip members with an `_extra` member in front of
//!   the tarballs and an unknown member behind them, also hand-wrapped.
//!
//! The compressed fixtures need the matching codec features, so the file is
//! gated on all of them.
#![cfg(all(
    feature = "deb",
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "bzip2",
    feature = "lzma"
))]

use fstool::block::MemoryBackend;
use fstool::fs::archive::deb::{self, Deb};
use fstool::fs::devnum::encode_devnum;
use fstool::fs::{EntryKind, Filesystem};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MTIME: u32 = 1_700_000_000;
const SHARE: &str = "/usr/share/fstool-fixture";

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(name),
    )
    .unwrap()
}

fn open(name: &str) -> (Deb, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(fixture(name));
    assert!(deb::probe(&mut dev).unwrap(), "{name}");
    let fs = Deb::open(&mut dev).unwrap();
    (fs, dev)
}

fn contents(fs: &mut Deb, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn big() -> Vec<u8> {
    (0..6000)
        .flat_map(|i| format!("{i:07}\n").into_bytes())
        .collect()
}

fn names(fs: &mut Deb, dev: &mut MemoryBackend, path: &str) -> Vec<String> {
    let mut v: Vec<String> = fs
        .list(dev, Path::new(path))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    v.sort();
    v
}

/// Everything the fixture tree holds, checked through the public API.
fn check_tree(fs: &mut Deb, dev: &mut MemoryBackend) {
    assert_eq!(names(fs, dev, "/"), ["DEBIAN", "dev", "etc", "usr"]);
    assert_eq!(names(fs, dev, "/usr"), ["bin", "share"]);
    assert_eq!(names(fs, dev, "/usr/bin"), ["hello", "hello-link", "suid"]);
    assert_eq!(
        names(fs, dev, "/DEBIAN"),
        ["conffiles", "control", "postinst"]
    );
    let long = "L".repeat(200);
    assert_eq!(
        names(fs, dev, SHARE),
        [
            long.as_str(),
            "a",
            "abs-link",
            "big.bin",
            "rel-link",
            "smörgås.txt"
        ]
    );

    // File bodies against the generator's inputs.
    assert_eq!(
        contents(fs, dev, "/usr/bin/hello"),
        b"#!/bin/sh\necho hello\n"
    );
    assert_eq!(contents(fs, dev, "/usr/bin/suid"), b"suid\n");
    assert_eq!(
        contents(fs, dev, "/usr/share/doc/fstool-fixture/README"),
        b"fstool fixture\n"
    );
    assert_eq!(
        contents(fs, dev, "/usr/share/doc/fstool-fixture/empty"),
        b""
    );
    assert_eq!(contents(fs, dev, &format!("{SHARE}/big.bin")), big());
    assert_eq!(
        contents(fs, dev, &format!("{SHARE}/{long}")),
        b"long name\n"
    );
    assert_eq!(
        contents(fs, dev, &format!("{SHARE}/a/b/c/d/e/leaf.txt")),
        b"deep\n"
    );
    assert_eq!(
        contents(fs, dev, &format!("{SHARE}/smörgås.txt")),
        b"utf8\n"
    );
    assert_eq!(
        contents(fs, dev, "/etc/fstool-fixture.conf"),
        b"key=value\n"
    );
    // Control members.
    let control = String::from_utf8(contents(fs, dev, "/DEBIAN/control")).unwrap();
    assert!(control.starts_with("Package: fstool-fixture\nVersion: 1.2-3\n"));
    assert_eq!(
        contents(fs, dev, "/DEBIAN/conffiles"),
        b"/etc/fstool-fixture.conf\n"
    );
    assert_eq!(
        contents(fs, dev, "/DEBIAN/postinst"),
        b"#!/bin/sh\nexit 0\n"
    );
    assert_eq!(
        fs.getattr(dev, Path::new("/DEBIAN/postinst")).unwrap().mode,
        0o755
    );

    // Attributes.
    let a = fs.getattr(dev, Path::new("/usr/bin/suid")).unwrap();
    assert_eq!((a.kind, a.mode, a.size), (EntryKind::Regular, 0o4755, 5));
    assert_eq!((a.uid, a.gid, a.nlink, a.mtime), (0, 0, 1, MTIME));
    let a = fs
        .getattr(dev, Path::new("/etc/fstool-fixture.conf"))
        .unwrap();
    assert_eq!((a.mode, a.uid, a.gid), (0o600, 1234, 5678));
    let a = fs.getattr(dev, Path::new("/usr/share")).unwrap();
    assert_eq!((a.kind, a.mode, a.nlink), (EntryKind::Dir, 0o755, 4));
    let a = fs
        .getattr(dev, Path::new(&format!("{SHARE}/big.bin")))
        .unwrap();
    assert_eq!((a.size, a.blocks), (48_000, 94));

    // Hard link: one inode, two names, same bytes.
    let h = fs.getattr(dev, Path::new("/usr/bin/hello")).unwrap();
    let l = fs.getattr(dev, Path::new("/usr/bin/hello-link")).unwrap();
    assert_eq!(h.inode, l.inode);
    assert_eq!((h.nlink, l.nlink), (2, 2));
    assert_eq!((l.kind, l.size, l.mode), (EntryKind::Regular, 21, 0o755));
    assert_eq!(
        contents(fs, dev, "/usr/bin/hello-link"),
        b"#!/bin/sh\necho hello\n"
    );
    let listed = fs.list(dev, Path::new("/usr/bin")).unwrap();
    assert!(listed.iter().all(|e| e.kind == EntryKind::Regular));
    assert!(listed.iter().all(|e| e.inode != 0));

    // Symbolic links.
    let rel = format!("{SHARE}/rel-link");
    assert_eq!(
        fs.read_symlink(dev, Path::new(&rel)).unwrap(),
        Path::new("big.bin")
    );
    assert_eq!(
        fs.read_symlink(dev, Path::new(&format!("{SHARE}/abs-link")))
            .unwrap(),
        Path::new("/usr/bin/hello")
    );
    let a = fs.getattr(dev, Path::new(&rel)).unwrap();
    assert_eq!((a.kind, a.size), (EntryKind::Symlink, 7));
    assert!(fs.read_symlink(dev, Path::new("/usr/bin/hello")).is_err());

    // Special files.
    let a = fs.getattr(dev, Path::new("/dev/fixture-char")).unwrap();
    assert_eq!(
        (a.kind, a.rdev, a.mode),
        (EntryKind::Char, encode_devnum(1, 3), 0o640)
    );
    let a = fs.getattr(dev, Path::new("/dev/fixture-block")).unwrap();
    assert_eq!((a.kind, a.rdev), (EntryKind::Block, encode_devnum(8, 17)));
    let a = fs.getattr(dev, Path::new("/dev/fixture-fifo")).unwrap();
    assert_eq!((a.kind, a.rdev), (EntryKind::Fifo, 0));

    // Errors.
    assert!(fs.getattr(dev, Path::new("/nope")).is_err());
    assert!(fs.list(dev, Path::new("/usr/bin/hello")).is_err());
    assert!(fs.open_file_ro(dev, Path::new("/usr")).is_err());
    assert!(
        fs.list_xattrs(dev, Path::new("/usr/bin/hello"))
            .unwrap()
            .is_empty()
    );

    let st = fs.statfs(dev).unwrap();
    assert_eq!(st.blocks_free, 0);
    assert!(st.inodes >= 30);
}

#[test]
fn every_compressor() {
    for (file, version, control, data) in [
        ("deb_none.deb", "2.0", "none", "none"),
        ("deb_gzip.deb", "2.0", "gzip", "gzip"),
        ("deb_xz.deb", "2.0", "xz", "xz"),
        ("deb_zstd.deb", "2.0", "zstd", "zstd"),
        ("deb_bz2.deb", "2.0", "gzip", "bzip2"),
        ("deb_lzma.deb", "2.0", "gzip", "lzma"),
        ("deb_extra.deb", "2.0", "gzip", "gzip"),
        ("deb_old.deb", "0.939000", "gzip", "gzip"),
    ] {
        let (mut fs, mut dev) = open(file);
        assert_eq!(fs.format_version(), version, "{file}");
        assert_eq!(fs.compression(), (control, data), "{file}");
        check_tree(&mut fs, &mut dev);
    }
}

#[test]
fn seeking_and_interleaved_reads() {
    let big = big();
    for file in ["deb_none.deb", "deb_xz.deb", "deb_zstd.deb", "deb_bz2.deb"] {
        let (mut fs, mut dev) = open(file);
        let path = format!("{SHARE}/big.bin");
        let mut r = fs.open_file_reader(&mut dev, &path).unwrap();
        assert_eq!(fstool::fs::FileReadHandle::len(&r), 48_000);
        let mut buf = [0u8; 1000];
        // Forward, backward (forcing a restart of the stream), from the end.
        for off in [40_000u64, 123, 47_500, 0, 20_001] {
            r.seek(SeekFrom::Start(off)).unwrap();
            let n = r.read(&mut buf).unwrap();
            assert!(n > 0);
            assert_eq!(&buf[..n], &big[off as usize..off as usize + n], "{file}");
        }
        assert_eq!(r.seek(SeekFrom::End(-8)).unwrap(), 47_992);
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, b"0005999\n");
        assert_eq!(r.read(&mut buf).unwrap(), 0);
        r.seek(SeekFrom::Start(1 << 40)).unwrap();
        assert_eq!(r.read(&mut buf).unwrap(), 0);
        // A file that precedes the last one read, then a control member.
        assert_eq!(contents(&mut fs, &mut dev, "/usr/bin/suid"), b"suid\n");
        assert_eq!(
            contents(&mut fs, &mut dev, "/DEBIAN/conffiles"),
            b"/etc/fstool-fixture.conf\n"
        );
        assert_eq!(contents(&mut fs, &mut dev, &path), big);
    }
}

#[test]
fn foreign_data_is_not_a_package() {
    for bytes in [
        Vec::new(),
        b"!<arch>\n".to_vec(),
        b"!<arch>\nfoo.o/          0           0     0     644     4         `\nabcd".to_vec(),
        b"0.93".to_vec(),
        b"0.939000\nnot a number\n".to_vec(),
        vec![0u8; 4096],
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!deb::probe(&mut dev).unwrap());
        assert!(Deb::open(&mut dev).is_err());
    }
}

fn walk(fs: &mut Deb, dev: &mut MemoryBackend, path: &str, depth: u32, budget: &mut u32) {
    let Ok(entries) = fs.list(dev, Path::new(path)) else {
        return;
    };
    for e in entries {
        if *budget == 0 || depth > 16 {
            return;
        }
        *budget -= 1;
        let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
        let _ = fs.getattr(dev, Path::new(&child));
        let _ = fs.list_xattrs(dev, Path::new(&child));
        match e.kind {
            EntryKind::Dir => walk(fs, dev, &child, depth + 1, budget),
            EntryKind::Symlink => {
                let _ = fs.read_symlink(dev, Path::new(&child));
            }
            EntryKind::Regular => {
                if let Ok(mut r) = fs.open_file_reader(dev, &child) {
                    let mut sink = Vec::new();
                    let _ = r.by_ref().take(1 << 20).read_to_end(&mut sink);
                }
            }
            _ => {}
        }
    }
}

fn exercise(img: Vec<u8>) {
    let mut dev = MemoryBackend::from_bytes(img);
    let _ = deb::probe(&mut dev);
    if let Ok(mut fs) = Deb::open(&mut dev) {
        let _ = fs.statfs(&mut dev);
        let mut budget = 200;
        walk(&mut fs, &mut dev, "/", 0, &mut budget);
    }
}

#[test]
fn truncated_packages_never_panic() {
    for file in ["deb_gzip.deb", "deb_xz.deb", "deb_old.deb", "deb_bz2.deb"] {
        let base = fixture(file);
        let cuts = (0..140).chain((140..base.len()).step_by(211));
        for cut in cuts.filter(|&c| c < base.len()) {
            exercise(base[..cut].to_vec());
        }
    }
}

#[test]
fn corrupted_packages_never_panic() {
    for file in [
        "deb_gzip.deb",
        "deb_xz.deb",
        "deb_zstd.deb",
        "deb_lzma.deb",
        "deb_old.deb",
    ] {
        let base = fixture(file);
        // The ar headers and `debian-binary` densely, the compressed
        // tarballs at a stride; the mask varies with the position.
        let spots = (0..140).chain((140..base.len()).step_by(67));
        for pos in spots.filter(|&p| p < base.len()) {
            let mut img = base.clone();
            img[pos] ^= [0x01u8, 0x10, 0x80, 0xff][pos % 4];
            exercise(img);
        }
    }
    // Flips inside the stored tarballs hit tar headers directly.
    let base = fixture("deb_none.deb");
    for pos in (0..base.len()).step_by(173) {
        let mut img = base.clone();
        img[pos] ^= 0xff;
        exercise(img);
    }
}

#[test]
fn reader_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<Deb>();
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = fstool::block::MemoryBackend::from_bytes(include_bytes!("deb_gzip.deb").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Deb);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "deb");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
