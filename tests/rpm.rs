//! RPM package reader tests.
//!
//! `rpm_*.rpm` come from `tests/rpm_mkfixtures.sh`, run in
//! `docker run --rm fedora:latest` (rpm / rpmbuild 6.1.0); see the script
//! for the spec files and the exact commands:
//!
//! * `rpm_none.rpm`, `rpm_gzip.rpm`, `rpm_bzip2.rpm`, `rpm_xz.rpm`,
//!   `rpm_lzma.rpm`, `rpm_zstd.rpm`: format v4, `%_binary_payload`
//!   `w.ufdio`, `w9.gzdio`, `w9.bzdio`, `w6.xzdio`, `w6.lzdio`,
//!   `w19.zstdio`.
//! * `rpm_md5.rpm`: `%_binary_filedigest_algorithm 1` (MD5 file digests).
//! * `rpm_source.src.rpm`, `rpm_v6.src.rpm`: the source packages.
//! * `rpm_v6.rpm`: `%_rpmformat 6`.
//! * `rpm_large.rpm`: a 4 GiB + 1 byte file, which makes rpm write the
//!   stripped `07070X` cpio form (payload `w3.zstdio`).
//!
//! `rpm_v3_setup.rpm` is Red Hat Linux 6.0's `setup-2.0.2-1.noarch.rpm`
//! (license: public domain), built by RPM 2.95, a 3.0 pre-release: no
//! header regions, `OLDFILENAMES`, MD5 file digests, a header+payload MD5
//! in the signature, no `PAYLOADCOMPRESSOR`. Its listing was checked
//! against `rpm -qplv` of rpm 6.1.0.
//!
//! No tool writes the cpio CRC variant (`070702`) into a package, and a
//! file digest mismatch cannot be produced without also breaking a payload
//! digest, so those two cases use packages assembled by `build_package`
//! below.
//!
//! The compressed fixtures need the matching codec features, so the file is
//! gated on all of them.
#![cfg(all(
    feature = "rpm",
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "bzip2",
    feature = "lzma"
))]

use fstool::block::MemoryBackend;
use fstool::fs::archive::rpm::{self, Options, Rpm, Value, tag};
use fstool::fs::devnum::encode_devnum;
use fstool::fs::{EntryKind, FileReadHandle, Filesystem};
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

fn open(name: &str) -> (Rpm, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(fixture(name));
    assert!(rpm::probe(&mut dev).unwrap(), "{name}");
    let fs = Rpm::open(&mut dev).unwrap();
    (fs, dev)
}

fn contents(fs: &mut Rpm, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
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

fn names(fs: &mut Rpm, dev: &mut MemoryBackend, path: &str) -> Vec<String> {
    let mut v: Vec<String> = fs
        .list(dev, Path::new(path))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    v.sort();
    v
}

/// Everything the binary fixture package holds.
fn check_tree(fs: &mut Rpm, dev: &mut MemoryBackend) {
    assert_eq!(fs.name().as_deref(), Some("fstool-fixture"));
    assert_eq!(fs.version().as_deref(), Some("1.2"));
    assert_eq!(fs.release().as_deref(), Some("3"));
    assert_eq!(fs.arch().as_deref(), Some("noarch"));
    assert_eq!(fs.epoch(), Some(7));
    assert!(!fs.is_source());

    // Listings and attributes come from the header alone: nothing below
    // touches the payload until the first `contents` call.
    assert_eq!(names(fs, dev, "/"), ["dev", "etc", "usr", "var"]);
    assert_eq!(names(fs, dev, "/usr"), ["bin", "share"]);
    assert_eq!(
        names(fs, dev, "/usr/bin"),
        ["hello", "hello-link", "hello-link2", "suid"]
    );
    assert_eq!(
        names(fs, dev, "/dev"),
        ["fixture-block", "fixture-char", "fixture-fifo"]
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

    let a = fs.getattr(dev, Path::new("/usr/bin/suid")).unwrap();
    assert_eq!((a.kind, a.mode, a.size), (EntryKind::Regular, 0o4755, 5));
    assert_eq!((a.uid, a.gid, a.nlink, a.mtime), (0, 0, 1, MTIME));
    let a = fs
        .getattr(dev, Path::new("/etc/fstool-fixture.conf"))
        .unwrap();
    assert_eq!((a.mode, a.size), (0o600, 10));
    assert_eq!(
        fs.owner("/etc/fstool-fixture.conf").unwrap(),
        ("fixture".to_owned(), "fixgrp".to_owned())
    );
    assert_eq!(
        fs.owner("/usr/bin/hello").unwrap(),
        ("root".to_owned(), "root".to_owned())
    );
    // %config(noreplace) = CONFIG | NOREPLACE.
    assert_eq!(fs.file_flags("/etc/fstool-fixture.conf").unwrap(), 1 | 16);
    // A packaged directory, and one that is only implied by its children.
    let a = fs.getattr(dev, Path::new(SHARE)).unwrap();
    assert_eq!(
        (a.kind, a.mode, a.nlink, a.mtime),
        (EntryKind::Dir, 0o755, 3, MTIME)
    );
    let a = fs.getattr(dev, Path::new("/usr")).unwrap();
    assert_eq!((a.kind, a.mode, a.nlink), (EntryKind::Dir, 0o755, 4));
    assert!(fs.owner("/usr").is_err());
    let a = fs
        .getattr(dev, Path::new(&format!("{SHARE}/big.bin")))
        .unwrap();
    assert_eq!((a.size, a.blocks), (48_000, 94));

    // A hard-link set of three.
    let h = fs.getattr(dev, Path::new("/usr/bin/hello")).unwrap();
    for link in ["/usr/bin/hello-link", "/usr/bin/hello-link2"] {
        let l = fs.getattr(dev, Path::new(link)).unwrap();
        assert_eq!(h.inode, l.inode);
        assert_eq!((l.nlink, l.size, l.mode), (3, 25, 0o755));
    }
    assert_eq!(h.nlink, 3);
    let s = fs.getattr(dev, Path::new("/usr/bin/suid")).unwrap();
    assert_ne!(h.inode, s.inode);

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
    assert_eq!(
        (a.kind, a.rdev, a.mode),
        (EntryKind::Block, encode_devnum(8, 17), 0o660)
    );
    assert_eq!(
        fs.owner("/dev/fixture-block").unwrap(),
        ("root".to_owned(), "disk".to_owned())
    );
    let a = fs.getattr(dev, Path::new("/dev/fixture-fifo")).unwrap();
    assert_eq!((a.kind, a.rdev, a.mode), (EntryKind::Fifo, 0, 0o640));

    // A %ghost file is listed but has no bytes in the package.
    let ghost = "/var/log/fstool-fixture.log";
    assert_eq!(
        fs.file_flags(ghost).unwrap() & rpm::FILE_FLAG_GHOST,
        rpm::FILE_FLAG_GHOST
    );
    let a = fs.getattr(dev, Path::new(ghost)).unwrap();
    assert_eq!((a.kind, a.size), (EntryKind::Regular, 0));
    assert_eq!(contents(fs, dev, ghost), b"");

    // File bodies against the spec file's inputs (Fedora's brp-mangle-shebangs
    // rewrites `#!/bin/sh`).
    for link in ["hello", "hello-link", "hello-link2"] {
        assert_eq!(
            contents(fs, dev, &format!("/usr/bin/{link}")),
            b"#!/usr/bin/sh\necho hello\n"
        );
    }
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
fn every_payload_compressor() {
    for (file, compression) in [
        ("rpm_none.rpm", "none"),
        ("rpm_gzip.rpm", "gzip"),
        ("rpm_bzip2.rpm", "bzip2"),
        ("rpm_xz.rpm", "xz"),
        ("rpm_lzma.rpm", "lzma"),
        ("rpm_zstd.rpm", "zstd"),
        ("rpm_md5.rpm", "gzip"),
    ] {
        let (mut fs, mut dev) = open(file);
        assert_eq!(fs.payload_compression(), Some(compression), "{file}");
        assert_eq!(fs.format_version(), 4, "{file}");
        assert_eq!(fs.lead_version(), (3, 0), "{file}");
        fs.verify_payload(&mut dev).unwrap();
        check_tree(&mut fs, &mut dev);
    }
}

#[test]
fn format_v6() {
    let (mut fs, mut dev) = open("rpm_v6.rpm");
    assert_eq!(fs.format_version(), 6);
    assert_eq!(fs.lead_version(), (4, 0));
    assert_eq!(fs.tag(tag::RPMFORMAT).unwrap(), Some(Value::Int32(vec![6])));
    // v6 has 64-bit file sizes only, and SHA-256 plus SHA3-256 of the header.
    assert!(fs.tag(tag::FILESIZES).unwrap().is_none());
    assert!(matches!(
        fs.tag(tag::LONGFILESIZES).unwrap(),
        Some(Value::Int64(_))
    ));
    assert!(fs.signature_tag(tag::SIG_SHA3_256).unwrap().is_some());
    assert!(fs.signature_tag(tag::SIG_SHA1).unwrap().is_none());
    check_tree(&mut fs, &mut dev);

    let (mut fs, mut dev) = open("rpm_v6.src.rpm");
    assert_eq!(fs.format_version(), 6);
    assert!(fs.is_source());
    assert_eq!(
        contents(&mut fs, &mut dev, "/fixture-source.txt"),
        b"source file\n"
    );
}

#[test]
fn header_tags() {
    let (fs, _dev) = open("rpm_gzip.rpm");
    // Region tag first, then every type the header format has.
    assert_eq!(fs.tags().first(), Some(&tag::HEADERIMMUTABLE));
    assert!(matches!(
        fs.tag(tag::HEADERIMMUTABLE).unwrap(),
        Some(Value::Bin(b)) if b.len() == 16
    ));
    assert_eq!(
        fs.tag(tag::HEADERI18NTABLE).unwrap(),
        Some(Value::StringArray(vec!["C".into(), "de".into()]))
    );
    assert_eq!(
        fs.tag(tag::SUMMARY).unwrap(),
        Some(Value::I18nString(vec![
            "fixture package for the fstool rpm reader".into(),
            "Testpaket fuer den rpm-Leser".into()
        ]))
    );
    assert_eq!(
        fs.tag(tag::NAME).unwrap(),
        Some(Value::String("fstool-fixture".into()))
    );
    assert_eq!(fs.tag(tag::EPOCH).unwrap(), Some(Value::Int32(vec![7])));
    let Some(Value::Int16(modes)) = fs.tag(tag::FILEMODES).unwrap() else {
        panic!("FILEMODES is not INT16");
    };
    assert!(modes.contains(&0o104755));
    assert_eq!(
        fs.tag(tag::PAYLOADCOMPRESSOR).unwrap(),
        Some(Value::String("gzip".into()))
    );
    assert_eq!(
        fs.tag(tag::FILEDIGESTALGO).unwrap(),
        Some(Value::Int32(vec![8]))
    );
    assert!(fs.tag(999_999).unwrap().is_none());
    // Signature header: its own region and the header digests.
    assert!(fs.signature_tag(tag::HEADERSIGNATURES).unwrap().is_some());
    let Some(Value::String(sha)) = fs.signature_tag(tag::SIG_SHA256).unwrap() else {
        panic!("no SHA256 header digest");
    };
    assert_eq!(sha.len(), 64);

    // MD5 file digests are recorded without FILEDIGESTALGO.
    let (fs, _dev) = open("rpm_md5.rpm");
    assert!(fs.tag(tag::FILEDIGESTALGO).unwrap().is_none());
    let Some(Value::StringArray(d)) = fs.tag(tag::FILEDIGESTS).unwrap() else {
        panic!("no FILEDIGESTS");
    };
    assert!(d.iter().any(|d| d.len() == 32));
}

#[test]
fn source_package() {
    let (mut fs, mut dev) = open("rpm_source.src.rpm");
    assert!(fs.is_source());
    assert_eq!(fs.format_version(), 4);
    assert_eq!(
        names(&mut fs, &mut dev, "/"),
        ["fixture-source.txt", "fstool-fixture.spec"]
    );
    assert_eq!(
        contents(&mut fs, &mut dev, "/fixture-source.txt"),
        b"source file\n"
    );
    let spec = String::from_utf8(contents(&mut fs, &mut dev, "/fstool-fixture.spec")).unwrap();
    assert!(spec.starts_with("Name: fstool-fixture\nEpoch: 7\n"));
    assert!(spec.ends_with("%ghost /var/log/fstool-fixture.log\n"));
    let a = fs
        .getattr(&mut dev, Path::new("/fstool-fixture.spec"))
        .unwrap();
    assert_eq!(a.size, spec.len() as u64);
}

/// RPM 3.x: no regions, OLDFILENAMES, MD5 everywhere.
#[test]
fn legacy_v3_package() {
    let (mut fs, mut dev) = open("rpm_v3_setup.rpm");
    assert_eq!(fs.format_version(), 3);
    assert_eq!(fs.lead_version(), (3, 0));
    assert!(!fs.is_source());
    assert_eq!(fs.name().as_deref(), Some("setup"));
    assert_eq!(fs.version().as_deref(), Some("2.0.2"));
    assert_eq!(fs.payload_compression(), Some("gzip"));
    assert!(fs.tag(tag::HEADERIMMUTABLE).unwrap().is_none());
    assert!(fs.tag(tag::BASENAMES).unwrap().is_none());
    assert!(matches!(
        fs.tag(tag::OLDFILENAMES).unwrap(),
        Some(Value::StringArray(v)) if v.len() == 15
    ));
    assert!(matches!(
        fs.signature_tag(tag::SIG_MD5).unwrap(),
        Some(Value::Bin(b)) if b.len() == 16
    ));
    // Checks the header+payload MD5 and the MD5 of each file.
    fs.verify_payload(&mut dev).unwrap();

    assert_eq!(names(&mut fs, &mut dev, "/"), ["etc", "var"]);
    // `rpm -qplv` of the same package.
    let expect: [(&str, u64, u16); 14] = [
        ("csh.cshrc", 723, 0o644),
        ("exports", 0, 0o644),
        ("group", 290, 0o644),
        ("host.conf", 26, 0o644),
        ("hosts.allow", 161, 0o644),
        ("hosts.deny", 347, 0o644),
        ("motd", 0, 0o644),
        ("passwd", 509, 0o644),
        ("printcap", 289, 0o644),
        ("profile", 546, 0o644),
        ("protocols", 1191, 0o644),
        ("securetty", 40, 0o600),
        ("services", 11121, 0o644),
        ("profile.d", 0, 0o755),
    ];
    assert_eq!(names(&mut fs, &mut dev, "/etc").len(), expect.len());
    for (name, size, mode) in expect {
        let path = format!("/etc/{name}");
        let a = fs.getattr(&mut dev, Path::new(&path)).unwrap();
        assert_eq!((a.size, a.mode), (size, mode), "{path}");
        if a.kind == EntryKind::Regular {
            assert_eq!(contents(&mut fs, &mut dev, &path).len() as u64, size);
        }
    }
    assert_eq!(
        contents(&mut fs, &mut dev, "/etc/host.conf"),
        b"order hosts,bind\nmulti on\n"
    );
    assert_eq!(
        contents(&mut fs, &mut dev, "/etc/securetty"),
        b"tty1\ntty2\ntty3\ntty4\ntty5\ntty6\ntty7\ntty8\n"
    );
    assert_eq!(
        fs.owner("/etc/passwd").unwrap(),
        ("root".to_owned(), "root".to_owned())
    );
    // 1995-07-28, from the header.
    let a = fs.getattr(&mut dev, Path::new("/etc/passwd")).unwrap();
    assert_eq!(a.mtime, 806_973_899);
}

/// A file of 4 GiB + 1 byte: 64-bit sizes and the stripped cpio form.
///
/// Digest verification is off here: hashing 4 GiB three times over (file,
/// uncompressed payload, and again on the way back) takes over a minute
/// in an unoptimised build. Without it the payload is still decoded twice,
/// once to index it and once to reach the end of the huge file.
#[test]
fn large_file_stripped_cpio() {
    let mut dev = MemoryBackend::from_bytes(fixture("rpm_large.rpm"));
    let mut opts = Options::default();
    opts.verify = false;
    // The header digests are cheap; check them with a default open.
    Rpm::open(&mut dev).unwrap();
    let mut fs = Rpm::open_with(&mut dev, opts).unwrap();
    assert_eq!(fs.payload_compression(), Some("zstd"));
    assert!(fs.tag(tag::FILESIZES).unwrap().is_none());
    let huge = (1u64 << 32) + 1;
    let a = fs
        .getattr(&mut dev, Path::new("/opt/large/huge.bin"))
        .unwrap();
    assert_eq!((a.size, a.blocks), (huge, huge.div_ceil(512)));
    assert_eq!(
        fs.read_symlink(&mut dev, "/opt/large/link").unwrap(),
        "sub/small.txt"
    );
    let mut r = fs
        .open_file_reader(&mut dev, "/opt/large/huge.bin")
        .unwrap();
    assert_eq!(r.len(), huge);
    let mut buf = [0xffu8; 4096];
    r.read_exact(&mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0));
    // The last two bytes: the end of the hole and the byte appended to it.
    r.seek(SeekFrom::End(-2)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, [0, b'X']);
    // Stored after the huge file, as the last member of a hard-link pair.
    for name in ["small.txt", "small-link.txt"] {
        let path = format!("/opt/large/sub/{name}");
        assert_eq!(
            fs.getattr(&mut dev, Path::new(&path)).unwrap().nlink,
            2,
            "{path}"
        );
        assert_eq!(contents(&mut fs, &mut dev, &path), b"after the huge file\n");
    }
}

#[test]
fn seeking_and_interleaved_reads() {
    let big = big();
    for file in ["rpm_none.rpm", "rpm_xz.rpm", "rpm_v6.rpm"] {
        let (mut fs, mut dev) = open(file);
        let path = format!("{SHARE}/big.bin");
        let mut r = fs.open_file_reader(&mut dev, &path).unwrap();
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
        assert_eq!(contents(&mut fs, &mut dev, "/usr/bin/suid"), b"suid\n");
        assert_eq!(contents(&mut fs, &mut dev, &path), big);
    }
}

#[test]
fn digests_are_verified() {
    let base = fixture("rpm_none.rpm");
    let payload = find(&base, b"07070100").unwrap();

    // A flipped header byte fails the open; listing never needs the payload.
    let mut img = base.clone();
    img[payload - 40] ^= 1;
    let mut dev = MemoryBackend::from_bytes(img.clone());
    let err = Rpm::open(&mut dev).err().unwrap().to_string();
    assert!(err.contains("digest mismatch"), "{err}");
    let mut opts = Options::default();
    opts.verify = false;
    assert!(Rpm::open_with(&mut dev, opts).is_ok());

    // A flipped payload byte: metadata still reads, file data does not.
    let at = find(&base, b"0000123\n").unwrap();
    let mut img = base.clone();
    img[at] ^= 1;
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = Rpm::open(&mut dev).unwrap();
    assert_eq!(names(&mut fs, &mut dev, "/"), ["dev", "etc", "usr", "var"]);
    let err = fs.verify_payload(&mut dev).unwrap_err().to_string();
    assert!(err.contains("payload digest mismatch"), "{err}");
    assert!(fs.open_file_reader(&mut dev, "/usr/bin/suid").is_err());
    // Without verification the damaged bytes come back as stored.
    let mut fs = Rpm::open_with(&mut dev, opts).unwrap();
    let got = contents(&mut fs, &mut dev, &format!("{SHARE}/big.bin"));
    assert_eq!(got.len(), 48_000);
    assert_ne!(got, big());
    assert_eq!(contents(&mut fs, &mut dev, "/usr/bin/suid"), b"suid\n");

    // The same for a compressed payload: its last bytes hold the gzip CRC.
    let mut img = fixture("rpm_gzip.rpm");
    let n = img.len();
    img[n - 6] ^= 0x40;
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = Rpm::open(&mut dev).unwrap();
    assert!(fs.verify_payload(&mut dev).is_err());
    assert!(fs.open_file_reader(&mut dev, "/usr/bin/suid").is_err());
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---- hand-assembled packages -------------------------------------------

/// One header structure: `(tag, type, count, data)` entries, each aligned
/// as rpm aligns its type.
fn header(entries: &[(u32, u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut index = Vec::new();
    let mut store = Vec::new();
    for (tag, ty, count, data) in entries {
        let align = match ty {
            3 => 2,
            4 => 4,
            5 => 8,
            _ => 1,
        };
        while store.len() % align != 0 {
            store.push(0);
        }
        for v in [*tag, *ty, store.len() as u32, *count] {
            index.extend_from_slice(&v.to_be_bytes());
        }
        store.extend_from_slice(data);
    }
    let mut out = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    out.extend_from_slice(&(store.len() as u32).to_be_bytes());
    out.extend(index);
    out.extend(store);
    out
}

fn strings(v: &[&str]) -> Vec<u8> {
    v.iter()
        .flat_map(|s| s.bytes().chain(std::iter::once(0)))
        .collect()
}

fn be32(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_be_bytes()).collect()
}

/// One `newc` member; `crc` selects the `070702` variant with its checksum.
fn cpio_member(name: &str, mode: u32, data: &[u8], crc: Option<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    let check = crc.unwrap_or(0);
    out.extend_from_slice(if crc.is_some() { b"070702" } else { b"070701" });
    for v in [
        1,
        mode,
        0,
        0,
        1,
        0,
        data.len() as u32,
        0,
        0,
        0,
        0,
        name.len() as u32 + 1,
        check,
    ] {
        out.extend_from_slice(format!("{v:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

const ALPHA: &[u8] = b"alpha file\n";
const BETA: &[u8] = b"beta file, a little longer\n";
// `printf '...' | md5sum` of the two bodies.
const ALPHA_MD5: &str = "dc384eb6943f1465e77885a369965036";
const BETA_MD5: &str = "e60e4a843a58a3bed0327f7b99ac5ed1";

/// A package without regions or payload digests: lead, an empty signature
/// header, a header with two files and their MD5 digests, a stored payload.
fn build_package(alpha_md5: &str, beta_md5: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0, 0, 1];
    out.resize(96, 0);
    out[78..80].copy_from_slice(&5u16.to_be_bytes());
    let sig = header(&[]);
    out.extend(&sig);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out.extend(header(&[
        (tag::NAME, 6, 1, strings(&["handmade"])),
        (
            tag::FILESIZES,
            4,
            2,
            be32(&[ALPHA.len() as u32, BETA.len() as u32]),
        ),
        (
            tag::FILEMODES,
            3,
            2,
            [0o100644u16, 0o100600]
                .iter()
                .flat_map(|m| m.to_be_bytes())
                .collect(),
        ),
        (tag::FILEMTIMES, 4, 2, be32(&[1000, 2000])),
        (tag::FILEDIGESTS, 8, 2, strings(&[alpha_md5, beta_md5])),
        (
            tag::OLDFILENAMES,
            8,
            2,
            strings(&["/opt/alpha", "/opt/beta"]),
        ),
    ]));
    out.extend_from_slice(payload);
    out
}

fn sum(data: &[u8]) -> u32 {
    data.iter().map(|&b| u32::from(b)).sum()
}

fn payload(alpha_crc: Option<u32>, beta_crc: Option<u32>) -> Vec<u8> {
    let mut p = cpio_member("./opt/alpha", 0o100644, ALPHA, alpha_crc);
    p.extend(cpio_member("./opt/beta", 0o100600, BETA, beta_crc));
    p.extend(cpio_member("TRAILER!!!", 0, b"", None));
    p
}

#[test]
fn file_digest_mismatch_fails_only_that_file() {
    let (alpha_md5, beta_md5) = (ALPHA_MD5, BETA_MD5);
    let img = build_package(alpha_md5, beta_md5, &payload(None, None));
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = Rpm::open(&mut dev).unwrap();
    assert_eq!(fs.format_version(), 3);
    assert_eq!(fs.payload_compression(), Some("none"));
    fs.verify_payload(&mut dev).unwrap();
    assert_eq!(contents(&mut fs, &mut dev, "/opt/alpha"), ALPHA);
    assert_eq!(contents(&mut fs, &mut dev, "/opt/beta"), BETA);
    let a = fs.getattr(&mut dev, Path::new("/opt/beta")).unwrap();
    assert_eq!((a.mode, a.mtime, a.size), (0o600, 2000, BETA.len() as u64));

    // A wrong digest for beta: alpha still reads.
    let wrong = "00000000000000000000000000000000";
    let img = build_package(alpha_md5, wrong, &payload(None, None));
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = Rpm::open(&mut dev).unwrap();
    assert_eq!(contents(&mut fs, &mut dev, "/opt/alpha"), ALPHA);
    let err = fs
        .open_file_reader(&mut dev, "/opt/beta")
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("file digest mismatch"), "{err}");
}

#[test]
fn cpio_crc_variant() {
    let (alpha_md5, beta_md5) = (ALPHA_MD5, BETA_MD5);
    let img = build_package(
        alpha_md5,
        beta_md5,
        &payload(Some(sum(ALPHA)), Some(sum(BETA))),
    );
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = Rpm::open(&mut dev).unwrap();
    assert_eq!(contents(&mut fs, &mut dev, "/opt/alpha"), ALPHA);
    assert_eq!(contents(&mut fs, &mut dev, "/opt/beta"), BETA);

    // A wrong cpio checksum is caught even with digest checks off.
    let img = build_package(
        alpha_md5,
        beta_md5,
        &payload(Some(sum(ALPHA) + 1), Some(sum(BETA))),
    );
    let mut dev = MemoryBackend::from_bytes(img);
    let mut opts = Options::default();
    opts.verify = false;
    let mut fs = Rpm::open_with(&mut dev, opts).unwrap();
    assert!(fs.open_file_reader(&mut dev, "/opt/alpha").is_err());
    assert_eq!(contents(&mut fs, &mut dev, "/opt/beta"), BETA);
}

#[test]
fn foreign_data_is_not_a_package() {
    for bytes in [
        Vec::new(),
        vec![0xed, 0xab, 0xee, 0xdb],
        vec![0u8; 4096],
        // A lead with nothing behind it.
        {
            let mut v = vec![0xed, 0xab, 0xee, 0xdb, 3, 0];
            v.resize(200, 0);
            v
        },
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!rpm::probe(&mut dev).unwrap());
        assert!(Rpm::open(&mut dev).is_err());
    }
}

// ---- robustness ----------------------------------------------------------

fn walk(fs: &mut Rpm, dev: &mut MemoryBackend, path: &str, depth: u32, budget: &mut u32) {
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
        let _ = fs.owner(&child);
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
    let _ = rpm::probe(&mut dev);
    // Without verification the parsers see the damage instead of a digest
    // check rejecting it up front; with it, the digest paths run.
    for verify in [false, true] {
        let mut opts = Options::default();
        opts.verify = verify;
        if let Ok(mut fs) = Rpm::open_with(&mut dev, opts) {
            let _ = fs.statfs(&mut dev);
            let _ = (fs.name(), fs.epoch(), fs.is_source(), fs.format_version());
            for t in fs.tags().into_iter().take(200) {
                let _ = fs.tag(t);
            }
            let mut budget = 200;
            walk(&mut fs, &mut dev, "/", 0, &mut budget);
        }
    }
}

#[test]
fn truncated_packages_never_panic() {
    for file in [
        "rpm_gzip.rpm",
        "rpm_none.rpm",
        "rpm_v6.rpm",
        "rpm_v3_setup.rpm",
    ] {
        let base = fixture(file);
        let cuts = (0..120).chain((120..base.len()).step_by(307));
        for cut in cuts.filter(|&c| c < base.len()) {
            exercise(base[..cut].to_vec());
        }
    }
}

#[test]
fn corrupted_packages_never_panic() {
    for file in [
        "rpm_gzip.rpm",
        "rpm_xz.rpm",
        "rpm_v6.rpm",
        "rpm_source.src.rpm",
        "rpm_v3_setup.rpm",
    ] {
        let base = fixture(file);
        // The lead and the start of the signature header densely, then the
        // main header's index entries (it starts at the second header
        // magic), the rest at a stride; the mask varies with the position.
        let main = 100 + find(&base[100..], &[0x8e, 0xad, 0xe8, 0x01]).unwrap();
        let spots = (0..130)
            .chain((main..main + 1400).step_by(5))
            .chain((130..base.len()).step_by(257));
        for pos in spots.filter(|&p| p < base.len()) {
            let mut img = base.clone();
            img[pos] ^= [0x01u8, 0x80, 0xff][pos % 3];
            exercise(img);
        }
    }
    // A stored payload: flips land in cpio headers and file bodies. (The
    // stripped cpio form is covered by rpm_v6.rpm above; walking the 4 GiB
    // fixture once per flip would take hours.)
    for file in ["rpm_none.rpm"] {
        let base = fixture(file);
        for pos in (0..base.len().min(40_000)).step_by(499) {
            let mut img = base.clone();
            img[pos] ^= 0xff;
            exercise(img);
        }
    }
}

#[test]
fn reader_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<Rpm>();
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = fstool::block::MemoryBackend::from_bytes(include_bytes!("rpm_gzip.rpm").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Rpm);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "rpm");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
