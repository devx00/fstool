//! xar archive reader tests.
//!
//! `xar_gzip.xar`, `xar_bzip2.xar`, `xar_none.xar`, `xar_sha512.xar` come
//! from `tests/xar_mkfixtures.sh`, run on macOS with the system
//! `/usr/bin/xar` (1.8dev): `--compression gzip` (SHA-1 checksums),
//! `--compression bzip2 --toc-cksum sha256 --file-cksum sha256`,
//! `--compression none`, and `--toc-cksum sha512 --file-cksum sha512`. The
//! tree has extended attributes, hard links, symbolic links, a FIFO and a
//! socket. That xar is built without lzma, knows no md5 or `none` checksum
//! and cannot sign, and device nodes need root, so the rest comes from
//! `tests/xar_mkfixtures_linux.sh`: xar 1.6.1 (mackyle/xar) compiled in
//! `docker run --rm debian:bookworm-slim`:
//!
//! * `xar_linux_lzma.xar`: `--compression lzma`, md5 checksums, character
//!   and block devices.
//! * `xar_linux_xz.xar`: `--compression xz --toc-cksum sha256`, which this
//!   xar records as algorithm 3 ("other") with the name in a 64-byte
//!   header.
//! * `xar_linux_sha512.xar`: bzip2, "other" + `sha512`.
//! * `xar_linux_nocksum.xar`: `--toc-cksum none --file-cksum none`.
//! * `xar_linux_signed.xar`: `xar --sign` + `--inject-sig` with an RSA
//!   signature made by openssl.
//!
//! Archives assembled by `build` below cover what neither tool writes:
//! base64 names, a gzip (not zlib) member, and malformed tables of
//! contents.
//!
//! The bzip2, lzma and xz fixtures need those codec features, so the file
//! is gated on them.
#![cfg(all(feature = "xar", feature = "bzip2", feature = "xz", feature = "lzma"))]

use fstool::block::MemoryBackend;
use fstool::compression::{Algo, compress, decompress};
use fstool::fs::archive::xar::{self, Options, Xar};
use fstool::fs::devnum::encode_devnum;
use fstool::fs::{EntryKind, FileReadHandle, Filesystem};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MTIME: u32 = 1_700_000_000;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(name),
    )
    .unwrap()
}

fn open(name: &str) -> (Xar, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(fixture(name));
    assert!(xar::probe(&mut dev).unwrap(), "{name}");
    let fs = Xar::open(&mut dev).unwrap();
    (fs, dev)
}

fn unverified() -> Options {
    let mut o = Options::default();
    o.verify = false;
    o
}

fn contents(fs: &mut Xar, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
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

/// The generator scripts' LCG: 5000 bytes that do not compress.
fn noise() -> Vec<u8> {
    let mut x: u64 = 12345;
    (0..5000)
        .map(|_| {
            x = (x * 1_103_515_245 + 12345) & 0x7fff_ffff;
            (x >> 16) as u8
        })
        .collect()
}

fn names(fs: &mut Xar, dev: &mut MemoryBackend, path: &str) -> Vec<String> {
    let mut v: Vec<String> = fs
        .list(dev, Path::new(path))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    v.sort();
    v
}

fn xattr(fs: &mut Xar, dev: &mut MemoryBackend, path: &str) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = fs
        .list_xattrs(dev, Path::new(path))
        .unwrap()
        .into_iter()
        .map(|x| (x.name, x.value))
        .collect();
    v.sort();
    v
}

/// The macOS fixture tree.
fn check_mac_tree(fs: &mut Xar, dev: &mut MemoryBackend) {
    assert_eq!(names(fs, dev, "/"), ["tree"]);
    let long = "L".repeat(200);
    assert_eq!(
        names(fs, dev, "/tree"),
        [
            long.as_str(),
            "big.bin",
            "bin",
            "deep",
            "empty",
            "hello.txt",
            "links",
            "noise.bin",
            "special"
        ]
    );
    assert_eq!(
        names(fs, dev, "/tree/links"),
        ["abs", "hard", "hard2", "rel"]
    );
    assert_eq!(names(fs, dev, "/tree/special"), ["fifo", "sock"]);

    // File bodies against the generator's inputs.
    assert_eq!(contents(fs, dev, "/tree/hello.txt"), b"hello xar\n");
    assert_eq!(contents(fs, dev, "/tree/big.bin"), big());
    assert_eq!(contents(fs, dev, "/tree/noise.bin"), noise());
    assert_eq!(contents(fs, dev, "/tree/empty"), b"");
    assert_eq!(contents(fs, dev, "/tree/bin/tool"), b"#!/bin/sh\nexit 0\n");
    assert_eq!(contents(fs, dev, "/tree/bin/suid"), b"suid\n");
    assert_eq!(contents(fs, dev, &format!("/tree/{long}")), b"long name\n");
    assert_eq!(
        contents(fs, dev, "/tree/deep/a/b/c/d/e/leaf.txt"),
        b"deep\n"
    );

    // Attributes (the fixtures were made by uid 501, gid 20).
    let a = fs.getattr(dev, Path::new("/tree/bin/suid")).unwrap();
    assert_eq!((a.kind, a.mode, a.size), (EntryKind::Regular, 0o4755, 5));
    assert_eq!((a.uid, a.gid, a.nlink, a.mtime), (501, 20, 1, MTIME));
    let a = fs.getattr(dev, Path::new("/tree/bin/tool")).unwrap();
    assert_eq!(a.mode, 0o755);
    let a = fs.getattr(dev, Path::new("/tree/big.bin")).unwrap();
    assert_eq!((a.size, a.blocks), (48_000, 94));
    let a = fs.getattr(dev, Path::new("/tree")).unwrap();
    assert_eq!((a.kind, a.mode, a.nlink), (EntryKind::Dir, 0o755, 6));
    let a = fs.getattr(dev, Path::new("/")).unwrap();
    assert_eq!((a.kind, a.nlink), (EntryKind::Dir, 3));

    // One file under three names.
    let h = fs.getattr(dev, Path::new("/tree/hello.txt")).unwrap();
    assert_eq!((h.nlink, h.size, h.kind), (3, 10, EntryKind::Regular));
    for link in ["/tree/links/hard", "/tree/links/hard2"] {
        let l = fs.getattr(dev, Path::new(link)).unwrap();
        assert_eq!((l.inode, l.nlink, l.size), (h.inode, 3, 10));
        assert_eq!(contents(fs, dev, link), b"hello xar\n");
    }
    assert!(
        fs.list(dev, Path::new("/tree/links"))
            .unwrap()
            .iter()
            .filter(|e| e.kind == EntryKind::Regular)
            .all(|e| e.inode == h.inode && e.size == 10)
    );

    // Symbolic links.
    assert_eq!(
        fs.read_symlink(dev, Path::new("/tree/links/rel")).unwrap(),
        Path::new("../big.bin")
    );
    assert_eq!(
        fs.read_symlink(dev, Path::new("/tree/links/abs")).unwrap(),
        Path::new("/usr/bin/true")
    );
    let a = fs.getattr(dev, Path::new("/tree/links/rel")).unwrap();
    assert_eq!((a.kind, a.size), (EntryKind::Symlink, 10));
    assert!(fs.read_symlink(dev, Path::new("/tree/hello.txt")).is_err());

    // FIFO and socket.
    let a = fs.getattr(dev, Path::new("/tree/special/fifo")).unwrap();
    assert_eq!((a.kind, a.mode, a.size), (EntryKind::Fifo, 0o600, 0));
    let a = fs.getattr(dev, Path::new("/tree/special/sock")).unwrap();
    assert_eq!(a.kind, EntryKind::Socket);

    // Extended attributes, on a file and on a directory.
    let long_value: String = (0..300).map(|i| format!("attr{i:05};")).collect();
    assert_eq!(
        xattr(fs, dev, "/tree/hello.txt"),
        [
            ("user.fstool.long".to_owned(), long_value.into_bytes()),
            ("user.fstool.short".to_owned(), b"value-1".to_vec()),
        ]
    );
    assert_eq!(
        xattr(fs, dev, "/tree/deep"),
        [("user.fstool.dir".to_owned(), b"on-a-directory".to_vec())]
    );
    assert!(xattr(fs, dev, "/tree/big.bin").is_empty());

    // Errors.
    assert!(fs.getattr(dev, Path::new("/tree/nope")).is_err());
    assert!(fs.list(dev, Path::new("/tree/hello.txt")).is_err());
    assert!(fs.open_file_ro(dev, Path::new("/tree")).is_err());
    let st = fs.statfs(dev).unwrap();
    assert_eq!(st.blocks_free, 0);
    assert!(st.inodes >= 25);
}

#[test]
fn macos_xar_every_compression() {
    for (file, style, encoding) in [
        ("xar_gzip.xar", "sha1", "application/x-gzip"),
        ("xar_bzip2.xar", "sha256", "application/x-bzip2"),
        ("xar_none.xar", "sha1", "application/octet-stream"),
    ] {
        let (mut fs, mut dev) = open(file);
        assert_eq!(fs.version(), 1, "{file}");
        assert_eq!(fs.toc_checksum_style(), style, "{file}");
        assert_eq!(
            fs.encoding("/tree/big.bin").unwrap(),
            Some(encoding),
            "{file}"
        );
        assert_eq!(fs.encoding("/tree/empty").unwrap(), None, "{file}");
        assert!(fs.signatures().is_empty());
        check_mac_tree(&mut fs, &mut dev);
    }
    let (mut fs, mut dev) = open("xar_sha512.xar");
    assert_eq!(fs.toc_checksum_style(), "sha512");
    assert_eq!(names(&mut fs, &mut dev, "/tree/bin"), ["suid", "tool"]);
    assert_eq!(contents(&mut fs, &mut dev, "/tree/bin/suid"), b"suid\n");
}

/// The tree of the Linux fixtures, whole (`full`) or just `tree/sub`.
fn check_linux_tree(fs: &mut Xar, dev: &mut MemoryBackend, full: bool) {
    assert_eq!(names(fs, dev, "/tree/sub"), ["file.txt", "hard", "link"]);
    assert_eq!(
        contents(fs, dev, "/tree/sub/file.txt"),
        b"in a subdirectory\n"
    );
    assert_eq!(contents(fs, dev, "/tree/sub/hard"), b"hello xar\n");
    assert_eq!(
        fs.read_symlink(dev, Path::new("/tree/sub/link")).unwrap(),
        Path::new("../hello.txt")
    );
    let a = fs.getattr(dev, Path::new("/tree/sub/file.txt")).unwrap();
    assert_eq!((a.uid, a.gid, a.mode, a.mtime), (1234, 5678, 0o644, MTIME));
    if !full {
        assert_eq!(names(fs, dev, "/tree"), ["sub"]);
        return;
    }
    assert_eq!(
        names(fs, dev, "/tree"),
        ["big.bin", "dev", "empty", "hello.txt", "noise.bin", "sub"]
    );
    assert_eq!(contents(fs, dev, "/tree/big.bin"), big());
    assert_eq!(contents(fs, dev, "/tree/noise.bin"), noise());
    assert_eq!(contents(fs, dev, "/tree/empty"), b"");
    assert_eq!(contents(fs, dev, "/tree/hello.txt"), b"hello xar\n");
    let h = fs.getattr(dev, Path::new("/tree/hello.txt")).unwrap();
    let l = fs.getattr(dev, Path::new("/tree/sub/hard")).unwrap();
    assert_eq!((h.inode, h.nlink, l.nlink), (l.inode, 2, 2));
    // Device nodes.
    let a = fs.getattr(dev, Path::new("/tree/dev/char")).unwrap();
    assert_eq!(
        (a.kind, a.rdev, a.mode),
        (EntryKind::Char, encode_devnum(1, 3), 0o640)
    );
    let a = fs.getattr(dev, Path::new("/tree/dev/block")).unwrap();
    assert_eq!(
        (a.kind, a.rdev, a.mode),
        (EntryKind::Block, encode_devnum(8, 17), 0o640)
    );
    let a = fs.getattr(dev, Path::new("/tree/dev/fifo")).unwrap();
    assert_eq!((a.kind, a.rdev), (EntryKind::Fifo, 0));
}

#[test]
fn linux_xar_lzma_xz_and_checksum_styles() {
    let (mut fs, mut dev) = open("xar_linux_lzma.xar");
    assert_eq!(fs.toc_checksum_style(), "md5");
    assert_eq!(
        fs.encoding("/tree/big.bin").unwrap(),
        Some("application/x-lzma")
    );
    check_linux_tree(&mut fs, &mut dev, true);

    // "Other" checksum: algorithm 3 plus a name in a 64-byte header.
    let raw = fixture("xar_linux_xz.xar");
    assert_eq!(&raw[4..6], &64u16.to_be_bytes());
    assert_eq!(&raw[24..28], &3u32.to_be_bytes());
    assert_eq!(&raw[28..35], b"sha256\0");
    let (mut fs, mut dev) = open("xar_linux_xz.xar");
    assert_eq!(fs.toc_checksum_style(), "sha256");
    assert_eq!(
        fs.encoding("/tree/big.bin").unwrap(),
        Some("application/x-xz")
    );
    check_linux_tree(&mut fs, &mut dev, true);

    let (mut fs, mut dev) = open("xar_linux_sha512.xar");
    assert_eq!(fs.toc_checksum_style(), "sha512");
    assert_eq!(
        fs.encoding("/tree/sub/file.txt").unwrap(),
        Some("application/x-bzip2")
    );
    check_linux_tree(&mut fs, &mut dev, false);

    let (mut fs, mut dev) = open("xar_linux_nocksum.xar");
    assert_eq!(fs.toc_checksum_style(), "none");
    check_linux_tree(&mut fs, &mut dev, false);
}

#[test]
fn signatures_are_parsed_not_verified() {
    let (mut fs, mut dev) = open("xar_linux_signed.xar");
    let sigs = fs.signatures().to_vec();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].element, "signature");
    assert_eq!(sigs[0].style, "RSA");
    // Behind the 20-byte SHA-1 TOC checksum at the start of the heap.
    assert_eq!((sigs[0].offset, sigs[0].size), (20, 256));
    assert_eq!(sigs[0].certificates, 1);
    check_linux_tree(&mut fs, &mut dev, false);
}

#[test]
fn seeking_reads() {
    let big = big();
    for file in [
        "xar_gzip.xar",
        "xar_bzip2.xar",
        "xar_none.xar",
        "xar_linux_xz.xar",
    ] {
        let (fs, mut dev) = open(file);
        let mut r = fs.open_file_reader(&mut dev, "/tree/big.bin").unwrap();
        assert_eq!(r.len(), 48_000);
        let mut buf = [0u8; 1000];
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
        r.seek(SeekFrom::Start(1 << 40)).unwrap();
        assert_eq!(r.read(&mut buf).unwrap(), 0);
        // Back to the start and through to the end again.
        r.seek(SeekFrom::Start(0)).unwrap();
        let mut all = Vec::new();
        r.read_to_end(&mut all).unwrap();
        assert_eq!(all, big);
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn checksums_are_verified() {
    // Stored members: a flipped data byte is exactly a checksum failure.
    let base = fixture("xar_none.xar");
    let at = find(&base, b"0000123\n").unwrap();
    let mut img = base.clone();
    img[at] ^= 1;
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = Xar::open(&mut dev).unwrap();
    let mut out = Vec::new();
    let err = fs
        .open_file_reader(&mut dev, "/tree/big.bin")
        .unwrap()
        .read_to_end(&mut out)
        .unwrap_err();
    assert!(err.to_string().contains("checksum mismatch"), "{err}");
    // Other members are unaffected, and a partial read does not verify.
    assert_eq!(
        contents(&mut fs, &mut dev, "/tree/hello.txt"),
        b"hello xar\n"
    );
    let mut r = fs.open_file_reader(&mut dev, "/tree/big.bin").unwrap();
    let mut head = [0u8; 16];
    r.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"0000000\n0000001\n");
    drop(r);
    // Without verification the damaged bytes come back as stored.
    let mut fs = Xar::open_with(&mut dev, unverified()).unwrap();
    let got = contents(&mut fs, &mut dev, "/tree/big.bin");
    assert_eq!(got.len(), 48_000);
    assert_ne!(got, big());

    // A damaged extended attribute. Each of the three hard-linked names
    // carries its own copy of the attributes; one of them is hit.
    let at = find(&base, b"attr00007;").unwrap();
    let mut img = base.clone();
    img[at] ^= 1;
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = Xar::open(&mut dev).unwrap();
    let failing = ["/tree/hello.txt", "/tree/links/hard", "/tree/links/hard2"]
        .iter()
        .filter(|p| fs.list_xattrs(&mut dev, Path::new(p)).is_err())
        .count();
    assert_eq!(failing, 1);
    assert_eq!(xattr(&mut fs, &mut dev, "/tree/deep").len(), 1);

    // The TOC checksum sits at the start of the heap.
    for file in [
        "xar_gzip.xar",
        "xar_bzip2.xar",
        "xar_linux_lzma.xar",
        "xar_linux_xz.xar",
    ] {
        let mut img = fixture(file);
        let header = u16::from_be_bytes([img[4], img[5]]) as usize;
        let toc = u64::from_be_bytes(img[8..16].try_into().unwrap()) as usize;
        img[header + toc] ^= 1;
        let mut dev = MemoryBackend::from_bytes(img);
        let err = Xar::open(&mut dev).err().unwrap().to_string();
        assert!(err.contains("TOC checksum mismatch"), "{file}: {err}");
        assert!(Xar::open_with(&mut dev, unverified()).is_ok());
    }
}

// ---- hand-assembled archives ---------------------------------------------

/// Wrap a TOC and a heap in a version-1 xar header (no TOC checksum).
fn build(toc: &str, heap: &[u8]) -> Vec<u8> {
    let packed = compress(Algo::Zlib, toc.as_bytes()).unwrap();
    let mut out = b"xar!".to_vec();
    out.extend_from_slice(&28u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(packed.len() as u64).to_be_bytes());
    out.extend_from_slice(&(toc.len() as u64).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend(packed);
    out.extend_from_slice(heap);
    out
}

#[test]
fn handmade_base64_name_gzip_member_and_odd_entries() {
    let body = b"gzip framed member\n";
    let gz = compress(Algo::Gzip, body).unwrap();
    let toc = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<xar><toc>
 <file id="1"><name enctype="base64">Yi1uYW1l/w==</name><type>file</type>
  <data><offset>0</offset><length>{len}</length><size>{size}</size>
   <encoding style="application/x-gzip"/></data></file>
 <file id="2"><name>dir</name><type>directory</type><mode>0700</mode>
  <atime>1970-01-01T00:00:10Z</atime><mtime>2001-09-09T01:46:40Z</mtime>
  <ctime>2106-02-07T06:28:15Z</ctime>
  <file id="3"><name>stored</name><type>file</type>
   <data><offset>{len}</offset><length>4</length><size>4</size></data></file>
  <file id="4"><name>dangling</name><type link="99">hardlink</type></file>
  <file id="5"><name>..</name><type>file</type></file>
  <file id="6"><name>a/b</name><type>file</type></file>
  <file id="7"><type>file</type></file>
  <file id="8"><name>strange</name><type>whiteout</type></file>
 </file>
 <file id="9"><name>plain</name><type>file</type>
  <file id="10"><name>child-of-a-file</name><type>file</type></file></file>
 <file id="11"><name>outside</name><type>file</type>
  <data><offset>1000000</offset><length>10</length><size>10</size></data></file>
</toc></xar>"#,
        len = gz.len(),
        size = body.len()
    );
    let mut heap = gz.clone();
    heap.extend_from_slice(b"DATA");
    let mut dev = MemoryBackend::from_bytes(build(&toc, &heap));
    let mut fs = Xar::open(&mut dev).unwrap();
    assert_eq!(fs.toc_checksum_style(), "none");
    // The base64 name decodes to "b-name" plus a byte that is not UTF-8.
    assert_eq!(
        names(&mut fs, &mut dev, "/"),
        ["b-name\u{fffd}", "dir", "outside", "plain"]
    );
    assert_eq!(contents(&mut fs, &mut dev, "/b-name\u{fffd}"), body);
    // Entries with unusable names are dropped; the rest of the directory
    // stays.
    assert_eq!(
        names(&mut fs, &mut dev, "/dir"),
        ["dangling", "stored", "strange"]
    );
    assert_eq!(contents(&mut fs, &mut dev, "/dir/stored"), b"DATA");
    assert_eq!(contents(&mut fs, &mut dev, "/dir/dangling"), b"");
    let a = fs.getattr(&mut dev, Path::new("/dir")).unwrap();
    assert_eq!((a.mode, a.atime, a.mtime), (0o700, 10, 1_000_000_000));
    assert_eq!(a.ctime, u32::MAX);
    let a = fs.getattr(&mut dev, Path::new("/dir/strange")).unwrap();
    assert_eq!(a.kind, EntryKind::Unknown);
    assert!(fs.list(&mut dev, Path::new("/plain")).is_err());
    assert!(
        fs.getattr(&mut dev, Path::new("/plain/child-of-a-file"))
            .is_err()
    );
    // A member outside the heap fails on open of the file, not the archive.
    assert!(fs.open_file_reader(&mut dev, "/outside").is_err());
}

#[test]
fn foreign_data_is_not_an_archive() {
    for bytes in [
        Vec::new(),
        b"xar!".to_vec(),
        vec![0u8; 4096],
        // Header size below the minimum.
        b"xar!\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!xar::probe(&mut dev).unwrap());
        assert!(Xar::open(&mut dev).is_err());
    }
    // Format version 2 does not exist.
    let mut img = fixture("xar_sha512.xar");
    img[7] = 2;
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(Xar::open(&mut dev).is_err());
}

// ---- robustness ------------------------------------------------------------

fn walk(fs: &mut Xar, dev: &mut MemoryBackend, path: &str, depth: u32, budget: &mut u32) {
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
    let _ = xar::probe(&mut dev);
    // Unverified first, so damage reaches the parsers and decoders rather
    // than stopping at the TOC checksum.
    for opts in [unverified(), Options::default()] {
        if let Ok(mut fs) = Xar::open_with(&mut dev, opts) {
            let _ = fs.statfs(&mut dev);
            let _ = fs.signatures();
            let mut budget = 200;
            walk(&mut fs, &mut dev, "/", 0, &mut budget);
        }
    }
}

#[test]
fn truncated_archives_never_panic() {
    for file in ["xar_gzip.xar", "xar_linux_xz.xar", "xar_linux_signed.xar"] {
        let base = fixture(file);
        let cuts = (0..64).chain((64..base.len()).step_by(157));
        for cut in cuts.filter(|&c| c < base.len()) {
            exercise(base[..cut].to_vec());
        }
    }
}

#[test]
fn corrupted_archives_never_panic() {
    // Header and compressed TOC densely, the heap at a stride.
    for file in [
        "xar_gzip.xar",
        "xar_bzip2.xar",
        "xar_linux_lzma.xar",
        "xar_linux_xz.xar",
        "xar_linux_signed.xar",
    ] {
        let base = fixture(file);
        // The mask varies with the position.
        let spots = (0..64).chain((64..base.len()).step_by(131));
        for pos in spots.filter(|&p| p < base.len()) {
            let mut img = base.clone();
            img[pos] ^= [0x01u8, 0x80, 0x10][pos % 3];
            exercise(img);
        }
    }
    // Damage to the XML itself: rebuild the archive around a TOC with one
    // byte changed (flips in the compressed TOC mostly just fail to inflate).
    let base = fixture("xar_linux_lzma.xar");
    let header = u16::from_be_bytes([base[4], base[5]]) as usize;
    let packed = u64::from_be_bytes(base[8..16].try_into().unwrap()) as usize;
    let toc = decompress(Algo::Zlib, &base[header..header + packed], 1 << 20).unwrap();
    let heap = &base[header + packed..];
    for pos in (0..toc.len()).step_by(19) {
        let mut t = toc.clone();
        t[pos] = [b'<', b'9', b'/', 0xff][pos % 4];
        exercise(build(&String::from_utf8_lossy(&t), heap));
    }
}

/// A flat installer package from `pkgbuild --root pkgroot --identifier
/// invalid.fstool.fixture --version 1.0 --install-location /` (macOS
/// 26.6): gzip and stored members, and an entry (`PackageInfo`) with no
/// mode, owner or times at all.
#[test]
fn pkgbuild_flat_package() {
    let (mut fs, mut dev) = open("xar_pkgbuild.xar");
    assert_eq!(
        names(&mut fs, &mut dev, "/"),
        ["Bom", "PackageInfo", "Payload"]
    );
    let info = String::from_utf8(contents(&mut fs, &mut dev, "/PackageInfo")).unwrap();
    assert!(info.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<pkg-info "));
    assert!(info.contains("identifier=\"invalid.fstool.fixture\""));
    assert_eq!(
        fs.encoding("/Payload").unwrap(),
        Some("application/octet-stream")
    );
    let payload = contents(&mut fs, &mut dev, "/Payload");
    // A gzip-compressed cpio archive.
    assert_eq!(&payload[..2], &[0x1f, 0x8b]);
    let a = fs.getattr(&mut dev, Path::new("/Payload")).unwrap();
    // 2026-12-28T11:57:34Z, when the fixture was built.
    assert_eq!(
        (a.size, a.mode, a.uid, a.mtime),
        (182, 0o644, 501, 1_798_459_054)
    );
    let a = fs.getattr(&mut dev, Path::new("/PackageInfo")).unwrap();
    assert_eq!((a.size, a.mode, a.uid, a.mtime), (470, 0o644, 0, 0));
    assert_eq!(contents(&mut fs, &mut dev, "/Bom").len(), 57_663);
}

#[test]
fn reader_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<Xar>();
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev =
        fstool::block::MemoryBackend::from_bytes(include_bytes!("xar_bzip2.xar").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Xar);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "xar");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
