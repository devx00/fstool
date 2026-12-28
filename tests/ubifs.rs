//! UBIFS reader tests against images written by `mkfs.ubifs`.
//!
//! Fixtures: `tests/ubifs_*.img.zst`, produced by `tests/ubifs_mkfixtures.sh`
//! with mkfs.ubifs from mtd-utils 2.3.0 (Debian trixie package
//! `mtd-utils 1:2.3.0-1`) run as a plain-file generator in a container,
//! then compressed with `zstd -19`; the UBI images of `tests/ubi.rs`
//! (`tests/ubi_mkfixtures.sh`) supply UBIFS inside UBI volumes. The tests
//! therefore need the `zstd` feature to unpack the fixtures, and `lzo` and
//! `gzip` for the data-node compressors.
//!
//! - `ubifs_{none,lzo,zlib,zstd}.img`: `-m 512 -e 15872 -c 400 -x <compr>`
//!   over the full tree (see the script): every file type, hard links,
//!   holes, 300-entry directory, 255-byte name, R5 hash collisions,
//!   non-UTF-8 name, owners/modes/times, xattrs.
//! - `ubifs_test.img`: `-m 2048 -e 126976 -k test -F -x favor_lzo -f 16`.
//! - `ubifs_bigleb.img`: `-m 4096 -e 2088960`; `ubifs_biglpt.img`: `-c 8000`.
//! - `ubifs_enc_xts.img`: `--cipher AES-256-XTS --key K --key-descriptor
//!   0123456789abcdef` (full tree); `ubifs_enc_cbc.img`: `--cipher
//!   AES-128-CBC --padding 32 --key-descriptor fedcba9876543210 -x zstd`.
//!   K is the bytes 1..=64.
//! - `ubifs_auth_{sha256,sha512}.img`: `--hash-algo H --auth-key key.pem
//!   --auth-cert cert.pem` (offline-signed).
//!
//! `ubifs_kernel_unclean.img.zst` is captured from a mounted UBIFS volume
//! written by Debian 12's Linux 6.1.195 kernel in QEMU TCG, using mtdram
//! and UBI; the guest writes journal changes and keeps an unlinked file open
//! while copying raw MTD before unmount. Additional edge cases that are hard
//! to arrange deterministically (torn nodes, alternate tree layouts, and
//! authenticated journal records) are constructed with valid node checksums.

#![cfg(all(feature = "ubifs", feature = "zstd", feature = "lzo", feature = "gzip"))]

use fstool::Error;
use fstool::block::ubi::Ubi;
use fstool::block::{BlockDevice, MemoryBackend};
use fstool::compression::{Algo, decompress};
use fstool::fs::EntryKind;
use fstool::fs::ubifs::{
    self, Authentication, HashAlgorithm, MasterKey, Options, PolicyKey, Ubifs,
};
use purecrypto::hash::{Digest, Hmac, Sha256};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const NONE: &[u8] = include_bytes!("ubifs_none.img.zst");
const LZO: &[u8] = include_bytes!("ubifs_lzo.img.zst");
const ZLIB: &[u8] = include_bytes!("ubifs_zlib.img.zst");
const ZSTD: &[u8] = include_bytes!("ubifs_zstd.img.zst");
const TEST_HASH: &[u8] = include_bytes!("ubifs_test.img.zst");
const BIG_LEB: &[u8] = include_bytes!("ubifs_bigleb.img.zst");
const BIG_LPT: &[u8] = include_bytes!("ubifs_biglpt.img.zst");
const ENC_XTS: &[u8] = include_bytes!("ubifs_enc_xts.img.zst");
const ENC_CBC: &[u8] = include_bytes!("ubifs_enc_cbc.img.zst");
const AUTH_SHA256: &[u8] = include_bytes!("ubifs_auth_sha256.img.zst");
const AUTH_SHA512: &[u8] = include_bytes!("ubifs_auth_sha512.img.zst");
const UBI_NAND: &[u8] = include_bytes!("ubi_nand.img.zst");
const UBI_NOR: &[u8] = include_bytes!("ubi_nor.img.zst");
const UBI_2K: &[u8] = include_bytes!("ubi_2k.img.zst");

const XTS_DESCRIPTOR: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
const CBC_DESCRIPTOR: [u8; 8] = [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];

fn image(zst: &[u8]) -> Vec<u8> {
    decompress(Algo::Zstd, zst, 64 << 20).unwrap()
}

/// The fscrypt master key of the encrypted fixtures.
fn master_key(descriptor: [u8; 8]) -> MasterKey {
    MasterKey {
        raw: (1..=64).collect(),
        descriptor: Some(descriptor),
    }
}

fn with_key(descriptor: [u8; 8]) -> Options {
    Options {
        master_keys: vec![master_key(descriptor)],
        ..Options::default()
    }
}

fn try_open(bytes: Vec<u8>, opts: Options) -> fstool::Result<(Ubifs, MemoryBackend)> {
    let mut dev = MemoryBackend::from_bytes(bytes);
    Ubifs::open_with(&mut dev, opts).map(|fs| (fs, dev))
}

fn open(bytes: Vec<u8>) -> (Ubifs, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes);
    assert!(ubifs::probe(&mut dev).unwrap());
    (Ubifs::open(&mut dev).unwrap(), dev)
}

fn read(fs: &Ubifs, dev: &mut dyn BlockDevice, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("{path}: {e}"));
    out
}

fn names(fs: &Ubifs, dev: &mut dyn BlockDevice, path: &str) -> Vec<String> {
    let mut names: Vec<_> = fs
        .list_path(dev, path)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    names
}

fn stat(
    fs: &mut Ubifs,
    dev: &mut dyn BlockDevice,
    path: &str,
) -> fstool::Result<fstool::fs::FileAttrs> {
    fstool::fs::Filesystem::getattr(fs, dev, Path::new(path))
}

fn attrs(fs: &mut Ubifs, dev: &mut dyn BlockDevice, path: &str) -> fstool::fs::FileAttrs {
    stat(fs, dev, path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The generator of the fixture scripts: x = x * 69069 + 1 (mod 2^32).
fn lcg(n: usize, mut s: u32) -> Vec<u8> {
    (0..n)
        .map(|_| {
            s = s.wrapping_mul(69069).wrapping_add(1);
            (s >> 16) as u8
        })
        .collect()
}

fn lines(n: usize) -> Vec<u8> {
    (0..n)
        .flat_map(|i| format!("line {i:06} of the big file\n").into_bytes())
        .collect()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

/// Everything the full source tree holds, compared with what the script
/// put there.
fn check_full_tree(fs: &mut Ubifs, dev: &mut MemoryBackend, encrypted: bool) {
    let long = "L".repeat(255);
    let root = names(fs, dev, "/");
    let want = sorted(
        [
            "hello.txt",
            "empty",
            "big.txt",
            "random.bin",
            "sparse.bin",
            "holey.bin",
            "dir",
            "many",
            long.as_str(),
            "coll",
            "link",
            "longlink",
            "chr",
            "blk",
            "fifo",
            "sock",
            "hard1",
            "hard2",
            "naïve ☃.txt",
            "bad\u{fffd}name",
        ]
        .map(String::from)
        .to_vec(),
    );
    assert_eq!(root, want);

    // Kinds and sizes straight from the listing.
    let listing = fs.list_path(dev, "/").unwrap();
    let kind = |n: &str| listing.iter().find(|e| e.name == n).unwrap();
    assert_eq!(kind("hello.txt").kind, EntryKind::Regular);
    assert_eq!(kind("hello.txt").size, 12);
    assert_eq!(kind("big.txt").size, 336000);
    assert_eq!(kind("dir").kind, EntryKind::Dir);
    assert_eq!(kind("link").kind, EntryKind::Symlink);
    assert_eq!(kind("chr").kind, EntryKind::Char);
    assert_eq!(kind("blk").kind, EntryKind::Block);
    assert_eq!(kind("fifo").kind, EntryKind::Fifo);
    assert_eq!(kind("sock").kind, EntryKind::Socket);
    assert_eq!(kind("hard1").inode, kind("hard2").inode);

    // Small file, with owner, mode and time.
    assert_eq!(read(fs, dev, "/hello.txt"), b"hello ubifs\n");
    let a = attrs(fs, dev, "/hello.txt");
    assert_eq!(
        (a.kind, a.mode, a.uid, a.gid),
        (EntryKind::Regular, 0o644, 1000, 100)
    );
    assert_eq!((a.size, a.nlink, a.mtime), (12, 1, 1_000_000_000));
    assert!(a.ctime > 1_700_000_000);
    assert_eq!(a.inode, kind("hello.txt").inode);
    assert_eq!(a.blocks, 8);
    assert_eq!(read(fs, dev, "/empty"), b"");
    // An encryption context is an xattr and counts as space.
    assert_eq!(
        attrs(fs, dev, "/empty").blocks,
        if encrypted { 8 } else { 0 }
    );

    // A file of 83 blocks: its data keys span several index nodes.
    let big = lines(12000);
    assert_eq!(read(fs, dev, "big.txt"), big);
    let a = attrs(fs, dev, "/big.txt");
    assert_eq!((a.mode, a.size, a.uid), (0o4755, 336000, 0));
    {
        let mut r = fs.open_file_reader(dev, "/big.txt").unwrap();
        assert_eq!(fstool::fs::FileReadHandle::len(&r), 336000);
        let mut buf = [0u8; 10000];
        r.seek(SeekFrom::Start(4090)).unwrap();
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf[..], big[4090..14090]);
        r.seek(SeekFrom::End(-5)).unwrap();
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, big[335995..]);
        r.seek(SeekFrom::Current(-200000)).unwrap();
        r.read_exact(&mut buf[..7]).unwrap();
        assert_eq!(buf[..7], big[136000..136007]);
        r.seek(SeekFrom::Start(400000)).unwrap();
        assert_eq!(r.read(&mut buf).unwrap(), 0);
        assert!(r.seek(SeekFrom::Current(-500000)).is_err());
    }

    // Incompressible data (stored uncompressed whatever the compressor).
    assert_eq!(read(fs, dev, "/random.bin"), lcg(10000, 1));

    // Holes: blocks without a data node.
    let mut sparse = vec![b'A'; 4096];
    sparse.extend_from_slice(&[0u8; 12288]);
    sparse.extend_from_slice(b"tail");
    assert_eq!(read(fs, dev, "/sparse.bin"), sparse);
    let holey = read(fs, dev, "/holey.bin");
    assert_eq!(holey.len(), 1048579);
    assert!(holey[..1048576].iter().all(|&b| b == 0));
    assert_eq!(&holey[1048576..], b"end");

    // Nested directories.
    assert_eq!(names(fs, dev, "/dir"), ["sub"]);
    assert_eq!(names(fs, dev, "dir/sub/"), ["deep"]);
    assert_eq!(read(fs, dev, "/dir/sub/deep/file"), b"deep\n");
    let d = attrs(fs, dev, "/dir");
    assert_eq!((d.kind, d.mode, d.nlink), (EntryKind::Dir, 0o700, 3));
    assert!(d.size > 0);
    assert_eq!(attrs(fs, dev, "/dir/sub/deep").nlink, 2);

    // A directory whose entries span several index nodes.
    let many = names(fs, dev, "/many");
    assert_eq!(many.len(), 300);
    for (i, name) in many.iter().enumerate() {
        assert_eq!(*name, format!("f{i:03}"));
    }
    for i in [0, 1, 99, 150, 299] {
        assert_eq!(
            read(fs, dev, &format!("/many/f{i:03}")),
            format!("file {i}\n").into_bytes()
        );
    }

    // The longest name UBIFS allows.
    assert_eq!(read(fs, dev, &format!("/{long}")), b"long\n");

    // Names with equal R5 hashes (and, under the test hash, equal first
    // four bytes) each resolve to their own file.
    let coll = [
        "c-vwouoge",
        "c-ecn9i6s",
        "c-mp6iwx5",
        "c-97zrogw",
        "sameA",
        "sameB",
        "sameC",
    ];
    assert_eq!(
        names(fs, dev, "/coll"),
        sorted(coll.map(String::from).to_vec())
    );
    for n in coll {
        assert_eq!(
            read(fs, dev, &format!("/coll/{n}")),
            format!("{n}\n").into_bytes()
        );
    }
    assert!(fs.open_file_reader(dev, "/coll/c-vwouogf").is_err());

    // Symlinks, short and long.
    assert_eq!(fs.read_symlink(dev, "/link").unwrap(), "hello.txt");
    assert_eq!(fs.read_symlink(dev, "/longlink").unwrap(), "x".repeat(200));
    let l = attrs(fs, dev, "/link");
    assert_eq!((l.kind, l.mode), (EntryKind::Symlink, 0o777));
    if !encrypted {
        assert_eq!(l.size, 9);
    }
    assert!(fs.read_symlink(dev, "/hello.txt").is_err());

    // Device numbers in the kernel's dev_t layout: 4:5 and 8:300.
    let c = attrs(fs, dev, "/chr");
    assert_eq!((c.kind, c.rdev, c.size), (EntryKind::Char, 0x405, 0));
    let b = attrs(fs, dev, "/blk");
    assert_eq!((b.kind, b.rdev), (EntryKind::Block, 0x10082c));
    assert_eq!(attrs(fs, dev, "/fifo").kind, EntryKind::Fifo);
    assert_eq!(attrs(fs, dev, "/sock").kind, EntryKind::Socket);

    // Hard links share the inode.
    let (h1, h2) = (attrs(fs, dev, "/hard1"), attrs(fs, dev, "/hard2"));
    assert_eq!((h1.inode, h1.nlink), (h2.inode, 2));
    assert_eq!(read(fs, dev, "/hard2"), b"hard\n");

    // UTF-8 and non-UTF-8 names; the latter resolves as it is listed.
    assert_eq!(read(fs, dev, "/naïve ☃.txt"), b"utf8\n");
    assert_eq!(read(fs, dev, "/bad\u{fffd}name"), b"raw\n");

    // Extended attributes.
    let mut x = fs.xattrs(dev, "/hello.txt").unwrap();
    x.sort_by(|a, b| a.name.cmp(&b.name));
    let x: Vec<_> = x.iter().map(|p| (p.name.as_str(), &p.value[..])).collect();
    assert_eq!(
        x,
        [
            ("user.bin", &[0u8, 1, 2, 0xff][..]),
            ("user.comment", b"a comment")
        ]
    );
    let x = fs.xattrs(dev, "/dir").unwrap();
    assert_eq!(x.len(), 1);
    assert_eq!(
        (x[0].name.as_str(), &x[0].value[..]),
        ("user.dirattr", &b"d"[..])
    );
    assert!(fs.xattrs(dev, "/empty").unwrap().is_empty());

    // Errors, not panics, for paths that do not fit.
    assert!(fs.list_path(dev, "/hello.txt").is_err());
    assert!(fs.list_path(dev, "/nope").is_err());
    assert!(fs.open_file_reader(dev, "/dir").is_err());
    assert!(fs.open_file_reader(dev, "/hello.txt/x").is_err());
    assert!(stat(fs, dev, "/many/f300").is_err());
}

#[test]
fn every_compressor_reads_the_full_tree() {
    for (zst, compr) in [(NONE, "none"), (LZO, "lzo"), (ZLIB, "zlib"), (ZSTD, "zstd")] {
        let (mut fs, mut dev) = open(image(zst));
        let info = fs.info();
        assert_eq!(info.default_compr, compr);
        assert_eq!((info.fmt_version, info.key_hash), (4, "r5"));
        assert_eq!(
            (info.leb_size, info.min_io_size, info.fanout),
            (15872, 512, 8)
        );
        assert_eq!(info.max_leb_cnt, 400);
        assert!(!info.big_lpt && !info.space_fixup && !info.double_hash && !info.encryption);
        assert_eq!(info.authentication, Authentication::None);
        assert!(!info.unclean);
        assert_eq!((info.journal_buds, info.journal_nodes), (0, 0));
        assert!(fs.orphans().is_empty());
        assert!(fs.ubi_volume().is_none());
        check_full_tree(&mut fs, &mut dev, false);
        assert!(
            fs.encryption_policy(&mut dev, "/hello.txt")
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn filesystem_trait() {
    let (mut fs, mut dev) = open(image(LZO));
    let fs: &mut dyn fstool::fs::Filesystem = &mut fs;
    let root = fs.list(&mut dev, Path::new("/")).unwrap();
    assert_eq!(root.len(), 20);
    assert!(root.iter().all(|e| e.name != "." && e.name != ".."));
    let mut out = Vec::new();
    fs.read_file(&mut dev, Path::new("/dir/sub/deep/file"))
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, b"deep\n");
    let mut h = fs.open_file_ro(&mut dev, Path::new("/big.txt")).unwrap();
    assert_eq!(h.len(), 336000);
    h.seek(SeekFrom::Start(28 * 11999)).unwrap();
    let mut last = String::new();
    h.read_to_string(&mut last).unwrap();
    assert_eq!(last, "line 011999 of the big file\n");
    drop(h);
    assert_eq!(
        fs.read_symlink(&mut dev, Path::new("/link")).unwrap(),
        Path::new("hello.txt")
    );
    let x = fs.list_xattrs(&mut dev, Path::new("/dir")).unwrap();
    assert_eq!(x[0].name, "user.dirattr");
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!((st.block_size, st.name_max), (4096, 255));
    // 25 LEBs, 11 of them before the main area.
    assert_eq!(st.blocks, 14 * 15872 / 4096);
    assert!(st.blocks_free > 0 && st.blocks_free <= st.blocks);
    assert!(matches!(
        fs.remove(&mut dev, Path::new("/hello.txt")),
        Err(Error::Immutable { .. })
    ));
}

fn check_small_tree(fs: &mut Ubifs, dev: &mut MemoryBackend) {
    let long = "N".repeat(200);
    assert_eq!(
        names(fs, dev, "/"),
        sorted(
            ["hello.txt", "d", "link", long.as_str()]
                .map(String::from)
                .to_vec()
        )
    );
    assert_eq!(
        names(fs, dev, "/d"),
        ["random.bin", "sameA", "sameB", "sameC", "text.txt"]
    );
    assert_eq!(read(fs, dev, "/hello.txt"), b"hello ubifs\n");
    assert_eq!(read(fs, dev, "/d/text.txt"), lines(2000));
    assert_eq!(read(fs, dev, "/d/random.bin"), lcg(9000, 2));
    for n in ["sameA", "sameB", "sameC"] {
        assert_eq!(
            read(fs, dev, &format!("/d/{n}")),
            format!("{n}\n").into_bytes()
        );
    }
    assert_eq!(fs.read_symlink(dev, "/link").unwrap(), "d/text.txt");
    assert_eq!(read(fs, dev, &format!("/{long}")), b"long\n");
    assert!(fs.open_file_reader(dev, "/d/sameD").is_err());
}

#[test]
fn test_key_hash_space_fixup_and_mixed_compressors() {
    let (mut fs, mut dev) = open(image(TEST_HASH));
    let info = fs.info();
    assert_eq!(info.key_hash, "test");
    assert!(info.space_fixup && !info.big_lpt);
    assert_eq!(
        (info.leb_size, info.min_io_size, info.fanout),
        (126976, 2048, 16)
    );
    // Under the test hash sameA, sameB and sameC share one key.
    check_small_tree(&mut fs, &mut dev);
}

#[test]
fn big_leb_and_big_lpt() {
    let (mut fs, mut dev) = open(image(BIG_LEB));
    let info = fs.info();
    assert_eq!((info.leb_size, info.min_io_size), (2088960, 4096));
    assert!(!info.big_lpt);
    check_small_tree(&mut fs, &mut dev);

    let (mut fs, mut dev) = open(image(BIG_LPT));
    let info = fs.info();
    assert!(info.big_lpt);
    assert_eq!(info.max_leb_cnt, 8000);
    check_small_tree(&mut fs, &mut dev);
}

#[test]
fn encrypted_xts_with_the_key() {
    let (mut fs, mut dev) = try_open(image(ENC_XTS), with_key(XTS_DESCRIPTOR)).unwrap();
    let info = fs.info();
    assert!(info.encryption && info.double_hash);
    assert_eq!(info.fmt_version, 5);
    check_full_tree(&mut fs, &mut dev, true);
    for path in ["/", "/hello.txt", "/dir/sub", "/link"] {
        let p = fs.encryption_policy(&mut dev, path).unwrap().unwrap();
        assert_eq!(
            (p.version, p.contents_mode, p.filenames_mode),
            (1, 1, 4),
            "{path}"
        );
        assert_eq!(p.master_key, PolicyKey::Descriptor(XTS_DESCRIPTOR));
        assert!(p.unlocked);
    }
    // Special files carry no policy: they have no content to encrypt.
    for path in ["/chr", "/blk", "/fifo", "/sock"] {
        assert!(fs.encryption_policy(&mut dev, path).unwrap().is_none());
    }
}

#[test]
fn encrypted_without_the_key() {
    let (mut fs, mut dev) = open(image(ENC_XTS));
    // Names are the kernel's no-key names: unreadable, but stable and
    // resolvable, so metadata of the whole tree can be walked.
    let root = fs.list_path(&mut dev, "/").unwrap();
    assert_eq!(root.len(), 20);
    let plain = ["hello.txt", "big.txt", "dir", "many"];
    assert!(root.iter().all(|e| !plain.contains(&e.name.as_str())));
    assert!(root.iter().all(|e| {
        e.name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }));
    let mut kinds = [0usize; 8];
    let mut files = 0;
    for e in &root {
        let path = format!("/{}", e.name);
        let a = attrs(&mut fs, &mut dev, &path);
        assert_eq!((a.kind, a.inode), (e.kind, e.inode));
        kinds[e.kind as usize] += 1;
        match e.kind {
            EntryKind::Regular => {
                files += 1;
                // mkfs.ubifs leaves files with several hard links
                // unencrypted; everything else needs the key.
                if fs.encryption_policy(&mut dev, &path).unwrap().is_none() {
                    assert_eq!(a.nlink, 2);
                    assert_eq!(read(&fs, &mut dev, &path), b"hard\n");
                    continue;
                }
                let err = fs.open_file_reader(&mut dev, &path).err().unwrap();
                assert!(matches!(err, Error::Unsupported(_)), "{err}");
                assert!(err.to_string().contains("0123456789abcdef"), "{err}");
            }
            EntryKind::Symlink => {
                assert!(matches!(
                    fs.read_symlink(&mut dev, &path),
                    Err(Error::Unsupported(_))
                ));
            }
            EntryKind::Dir => {
                // No-key names resolve below the root as well.
                for sub in fs.list_path(&mut dev, &path).unwrap() {
                    attrs(&mut fs, &mut dev, &format!("{path}/{}", sub.name));
                }
            }
            _ => {}
        }
        if matches!(e.kind, EntryKind::Dir | EntryKind::Symlink) {
            let p = fs.encryption_policy(&mut dev, &path).unwrap().unwrap();
            assert_eq!(p.master_key, PolicyKey::Descriptor(XTS_DESCRIPTOR));
            assert!(!p.unlocked);
        }
    }
    // 10 regular files (hard1 and hard2 are two names), 3 directories,
    // 2 symlinks, one each of the special files.
    assert_eq!(files, 11);
    assert_eq!(kinds[EntryKind::Dir as usize], 3);
    assert_eq!(kinds[EntryKind::Symlink as usize], 2);
    let many = root
        .iter()
        .filter(|e| e.kind == EntryKind::Dir)
        .map(|e| {
            fs.list_path(&mut dev, &format!("/{}", e.name))
                .unwrap()
                .len()
        })
        .max();
    assert_eq!(many, Some(300));
    // Plain names do not resolve, and a mangled no-key name does not
    // either.
    assert!(stat(&mut fs, &mut dev, "/hello.txt").is_err());
    let mut mangled = root[0].name.clone();
    let last = if mangled.ends_with('A') { 'B' } else { 'A' };
    mangled.pop();
    mangled.push(last);
    assert!(stat(&mut fs, &mut dev, &format!("/{mangled}")).is_err());
    // The user xattrs are not encrypted; the context is not listed.
    let total: usize = root
        .iter()
        .map(|e| fs.xattrs(&mut dev, &format!("/{}", e.name)).unwrap().len())
        .sum();
    assert_eq!(total, 3);

    // A key under another descriptor changes nothing.
    fs.add_master_key_with_descriptor(CBC_DESCRIPTOR, &master_key(CBC_DESCRIPTOR).raw)
        .unwrap();
    assert!(stat(&mut fs, &mut dev, "/hello.txt").is_err());
    // The wrong key under the right descriptor yields garbage names,
    // never the plain ones (and no panic).
    let (wrong, mut wdev) = try_open(
        image(ENC_XTS),
        Options {
            master_keys: vec![MasterKey {
                raw: vec![9; 64],
                descriptor: Some(XTS_DESCRIPTOR),
            }],
            ..Options::default()
        },
    )
    .unwrap();
    let garbage = wrong.list_path(&mut wdev, "/").unwrap();
    assert_eq!(garbage.len(), 20);
    assert!(garbage.iter().all(|e| !plain.contains(&e.name.as_str())));
    // Supplying the key afterwards unlocks the same handle.
    fs.add_master_key_with_descriptor(XTS_DESCRIPTOR, &master_key(XTS_DESCRIPTOR).raw)
        .unwrap();
    check_full_tree(&mut fs, &mut dev, true);
    assert!(fs.add_master_key(&[1, 2, 3]).is_err());
}

#[test]
fn encrypted_cbc_zstd_padding_32() {
    let (mut fs, mut dev) = try_open(image(ENC_CBC), with_key(CBC_DESCRIPTOR)).unwrap();
    assert_eq!(fs.info().default_compr, "zstd");
    check_small_tree(&mut fs, &mut dev);
    let p = fs
        .encryption_policy(&mut dev, "/d/text.txt")
        .unwrap()
        .unwrap();
    assert_eq!((p.version, p.contents_mode, p.filenames_mode), (1, 5, 6));
    // Padding 32 is policy flag value 3.
    assert_eq!(p.flags & 3, 3);
    assert_eq!(p.master_key, PolicyKey::Descriptor(CBC_DESCRIPTOR));

    // Without the key: every name padded to 32 bytes lists as a no-key
    // name and resolves.
    let (mut fs, mut dev) = open(image(ENC_CBC));
    let root = fs.list_path(&mut dev, "/").unwrap();
    assert_eq!(root.len(), 4);
    for e in &root {
        assert_eq!(
            attrs(&mut fs, &mut dev, &format!("/{}", e.name)).inode,
            e.inode
        );
    }
}

// ----------------------------------------------------------------------
// Hand-built structures
// ----------------------------------------------------------------------

const MAGIC: u32 = 0x0610_1831;
const T_INO: u8 = 0;
const T_DATA: u8 = 1;
const T_DENT: u8 = 2;
const T_XENT: u8 = 3;
const T_TRUN: u8 = 4;
const T_PAD: u8 = 5;
const T_MST: u8 = 7;
const T_REF: u8 = 8;
const T_ORPH: u8 = 11;
const T_AUTH: u8 = 12;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn ucrc(data: &[u8]) -> u32 {
    !fstool::crc::crc32(data)
}

/// Recompute the CRC of the node at `off`.
/// (A node whose length field was damaged keeps its stale CRC.)
fn fix_node(img: &mut [u8], off: usize) {
    let len = le32(img, off + 16) as usize;
    if len < 24 || off + len > img.len() {
        return;
    }
    let sum = ucrc(&img[off + 8..off + len]);
    img[off + 4..off + 8].copy_from_slice(&sum.to_le_bytes());
}

/// Every valid node of the image: (offset, type, length, sequence number).
fn nodes(img: &[u8]) -> Vec<(usize, u8, usize, u64)> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 24 <= img.len() {
        if le32(img, off) == MAGIC {
            let len = le32(img, off + 16) as usize;
            if len >= 24
                && off + len <= img.len()
                && ucrc(&img[off + 8..off + len]) == le32(img, off + 4)
            {
                out.push((off, img[off + 20], len, le64(img, off + 8)));
                off += len.next_multiple_of(8);
                continue;
            }
        }
        off += 8;
    }
    out
}

fn r5(name: &[u8]) -> u32 {
    let mut a = 0u32;
    for &b in name {
        let c = b as i8 as i32;
        a = a.wrapping_add((c << 4) as u32);
        a = a.wrapping_add((c >> 4) as u32);
        a = a.wrapping_mul(11);
    }
    a &= 0x1fff_ffff;
    if a <= 2 { a + 3 } else { a }
}

fn key(inum: u32, ty: u32, value: u32) -> [u8; 16] {
    let mut k = [0u8; 16];
    k[..4].copy_from_slice(&inum.to_le_bytes());
    k[4..8].copy_from_slice(&((ty << 29) | value).to_le_bytes());
    k
}

fn mk_node(ty: u8, sqnum: u64, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(24 + body.len());
    v.extend_from_slice(&MAGIC.to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&sqnum.to_le_bytes());
    v.extend_from_slice(&((24 + body.len()) as u32).to_le_bytes());
    v.extend_from_slice(&[ty, 0, 0, 0]);
    v.extend_from_slice(body);
    fix_node(&mut v, 0);
    v
}

struct Ino<'a> {
    inum: u32,
    mode: u32,
    nlink: u32,
    size: u64,
    mtime: u64,
    data: &'a [u8],
}

fn ino_node(sqnum: u64, i: Ino) -> Vec<u8> {
    let mut b = vec![0u8; 136];
    b[..16].copy_from_slice(&key(i.inum, 0, 0));
    b[24..32].copy_from_slice(&i.size.to_le_bytes());
    for off in [32, 40, 48] {
        b[off..off + 8].copy_from_slice(&i.mtime.to_le_bytes());
    }
    b[68..72].copy_from_slice(&i.nlink.to_le_bytes());
    b[72..76].copy_from_slice(&7u32.to_le_bytes());
    b[76..80].copy_from_slice(&8u32.to_le_bytes());
    b[80..84].copy_from_slice(&i.mode.to_le_bytes());
    b[88..92].copy_from_slice(&(i.data.len() as u32).to_le_bytes());
    b.extend_from_slice(i.data);
    mk_node(T_INO, sqnum, &b)
}

/// A directory entry (`ty` T_DENT) or xattr entry (T_XENT); `inum` 0
/// deletes the name.
fn dent_node(sqnum: u64, ty: u8, parent: u32, name: &[u8], inum: u32, itype: u8) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[..16].copy_from_slice(&key(parent, u32::from(ty), r5(name)));
    b[16..24].copy_from_slice(&u64::from(inum).to_le_bytes());
    b[25] = itype;
    b[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
    b.extend_from_slice(name);
    b.push(0);
    mk_node(ty, sqnum, &b)
}

fn data_node(sqnum: u64, inum: u32, block: u32, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 24];
    b[..16].copy_from_slice(&key(inum, 1, block));
    b[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(data);
    mk_node(T_DATA, sqnum, &b)
}

fn trun_node(sqnum: u64, inum: u32, old: u64, new: u64) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[..4].copy_from_slice(&inum.to_le_bytes());
    b[16..24].copy_from_slice(&old.to_le_bytes());
    b[24..32].copy_from_slice(&new.to_le_bytes());
    mk_node(T_TRUN, sqnum, &b)
}

/// Pad `buf` to a multiple of the minimum I/O unit the way UBIFS does:
/// a padding node, or padding bytes when the gap is too small for one.
fn pad_to(buf: &mut Vec<u8>, min_io: usize) {
    let aligned = buf.len().next_multiple_of(8);
    buf.resize(aligned, 0);
    let gap = buf.len().next_multiple_of(min_io) - buf.len();
    if gap >= 28 {
        buf.extend_from_slice(&mk_node(T_PAD, 0, &((gap - 28) as u32).to_le_bytes()));
        buf.resize(buf.len() + gap - 28, 0);
    } else {
        buf.resize(buf.len() + gap, 0xce);
    }
}

/// Offsets of the master nodes of the image.
fn masters(img: &[u8]) -> Vec<usize> {
    let leb = le32(img, 36) as usize;
    nodes(&img[..3 * leb])
        .into_iter()
        .filter(|n| n.1 == T_MST)
        .map(|n| n.0)
        .collect()
}

fn set_master_flags(img: &mut [u8], set: u32, clear: u32) {
    for off in masters(img) {
        let flags = (le32(img, off + 40) | set) & !clear;
        img[off + 40..off + 44].copy_from_slice(&flags.to_le_bytes());
        fix_node(img, off);
    }
}

/// Raise the eraseblock count in the superblock, as the kernel does when
/// it finds the volume larger than the image: room for a journal.
fn grow(mut img: Vec<u8>) -> Vec<u8> {
    let count = le32(&img, 40) + 8;
    img[40..44].copy_from_slice(&count.to_le_bytes());
    fix_node(&mut img, 0);
    img
}

/// Appends journal eraseblocks ("buds") to an image and references them
/// from the log, as a mounted file system does between commits.
struct Journal {
    img: Vec<u8>,
    leb: usize,
    min_io: usize,
    sqnum: u64,
    /// Next free offset in the log.
    log_at: usize,
    /// What the journal hash covers so far: the commit start node and
    /// the reference nodes.
    hashed: Vec<u8>,
    auth_key: Option<Vec<u8>>,
}

impl Journal {
    fn new(img: Vec<u8>, auth_key: Option<&[u8]>) -> Self {
        let leb = le32(&img, 36) as usize;
        let min_io = le32(&img, 32) as usize;
        let log = le32(&img, masters(&img)[0] + 44) as usize * leb;
        let used = (log..log + leb)
            .rev()
            .find(|&i| img[i] != 0xff)
            .map_or(0, |i| i + 1 - log);
        let sqnum = nodes(&img).iter().map(|n| n.3).max().unwrap() + 1;
        assert_eq!(img.len() % leb, 0);
        Self {
            hashed: img[log..log + 32].to_vec(),
            log_at: log + used.next_multiple_of(min_io),
            img,
            leb,
            min_io,
            sqnum,
            auth_key: auth_key.map(<[u8]>::to_vec),
        }
    }

    fn sq(&mut self) -> u64 {
        self.sqnum += 1;
        self.sqnum
    }

    /// Write `nodes` into a fresh eraseblock and reference it from the
    /// log. `authenticate` appends the authentication node (when the
    /// journal has a key). Returns the offset of the bud in the image.
    fn bud(&mut self, nodes: &[Vec<u8>], authenticate: bool) -> usize {
        let lnum = (self.img.len() / self.leb) as u32;
        assert!(lnum < le32(&self.img, 40));
        let mut body = vec![0u8; 40];
        body[..4].copy_from_slice(&lnum.to_le_bytes());
        body[8..12].copy_from_slice(&1u32.to_le_bytes());
        let sq = self.sq();
        let mut reference = mk_node(T_REF, sq, &body);
        self.hashed.extend_from_slice(&reference);
        pad_to(&mut reference, self.min_io);
        self.img[self.log_at..self.log_at + reference.len()].copy_from_slice(&reference);
        self.log_at += reference.len();

        let mut buf = Vec::new();
        let mut running = Sha256::new();
        running.update(&self.hashed);
        for n in nodes {
            running.update(n);
            buf.extend_from_slice(n);
            buf.resize(buf.len().next_multiple_of(8), 0);
        }
        if let (Some(key), true) = (&self.auth_key, authenticate) {
            let mut hmac = [0u8; 64];
            hmac[..32]
                .copy_from_slice(Hmac::<Sha256>::mac(key, running.finalize().as_ref()).as_ref());
            let sq = self.sq();
            buf.extend_from_slice(&mk_node(T_AUTH, sq, &hmac));
        }
        pad_to(&mut buf, self.min_io);
        assert!(buf.len() <= self.leb);
        let at = self.img.len();
        self.img.resize(at + self.leb, 0xff);
        self.img[at..at + buf.len()].copy_from_slice(&buf);
        at
    }
}

/// The journal the replay test applies to the LZO image. Returns the
/// image and the inode number of `/empty`.
fn journaled(auth_key: Option<&[u8]>, base: Vec<u8>) -> Vec<u8> {
    let (mut fs, mut dev) = try_open(base.clone(), Options::default()).unwrap();
    let hello = attrs(&mut fs, &mut dev, "/hello.txt").inode;
    let big = attrs(&mut fs, &mut dev, "/big.txt").inode;
    let empty = attrs(&mut fs, &mut dev, "/empty").inode;
    let coll = attrs(&mut fs, &mut dev, "/coll").inode;
    let (new, xattr, tmp) = (5000, 5001, 5002);
    let content = lcg(5000, 9);
    let big_content = lines(12000);

    let mut j = Journal::new(grow(base), auth_key);
    let reg = |inum, nlink, size| Ino {
        inum,
        mode: S_IFREG | 0o640,
        nlink,
        size,
        mtime: 1_234_567_890,
        data: &[],
    };
    let first = vec![
        // A new file of two blocks, with an xattr.
        ino_node(j.sq(), reg(new, 1, 5000)),
        data_node(j.sq(), new, 0, &content[..4096]),
        data_node(j.sq(), new, 1, &content[4096..]),
        dent_node(j.sq(), T_DENT, 1, b"newfile", new, 0),
        ino_node(
            j.sq(),
            Ino {
                data: b"jv!",
                ..reg(xattr, 1, 3)
            },
        ),
        dent_node(j.sq(), T_XENT, new, b"user.journal", xattr, 0),
        // hello.txt unlinked: the name goes, then the inode.
        dent_node(j.sq(), T_DENT, 1, b"hello.txt", 0, 0),
        ino_node(j.sq(), reg(hello, 0, 12)),
        // big.txt truncated to 10000 bytes: the truncation node, the
        // rewritten last block, the inode with its new size.
        trun_node(j.sq(), big, 336000, 10000),
        data_node(j.sq(), big, 2, &big_content[8192..10000]),
        ino_node(
            j.sq(),
            Ino {
                mode: S_IFREG | 0o4755,
                ..reg(big, 1, 10000)
            },
        ),
        // Of two names with one hash, one is removed and nothing else;
        // of the other pair, one is pointed at the new file.
        dent_node(j.sq(), T_DENT, coll, b"c-vwouoge", 0, 0),
        dent_node(j.sq(), T_DENT, coll, b"c-mp6iwx5", new, 0),
        // A file that the next bud deletes again.
        ino_node(j.sq(), reg(tmp, 1, 0)),
        dent_node(j.sq(), T_DENT, 1, b"tmpfile", tmp, 0),
        // Data that reached the flash before its inode did.
        data_node(j.sq(), empty, 1, b"late data"),
        // The root directory, touched by all of the above.
        ino_node(
            j.sq(),
            Ino {
                inum: 1,
                mode: S_IFDIR | 0o755,
                nlink: 5,
                size: 1600,
                mtime: 2_000_000_000,
                data: &[],
            },
        ),
    ];
    j.bud(&first, true);
    let second = vec![
        dent_node(j.sq(), T_DENT, 1, b"tmpfile", 0, 0),
        ino_node(j.sq(), reg(tmp, 0, 0)),
        dent_node(j.sq(), T_DENT, 1, b"second-bud", new, 0),
    ];
    let at = j.bud(&second, true);
    // A node cut short by power loss ends the bud.
    let used = (at..at + j.leb).rev().find(|&i| j.img[i] != 0xff).unwrap() + 1;
    let torn = dent_node(j.sq(), T_DENT, 1, b"torn", new, 0);
    j.img[used..used + 40].copy_from_slice(&torn[..40]);
    j.img
}

fn check_journaled(fs: &mut Ubifs, dev: &mut MemoryBackend, unclean: bool) {
    let info = fs.info();
    assert_eq!((info.journal_buds, info.journal_nodes), (2, 20));
    assert_eq!(info.unclean, unclean);
    let root = names(fs, dev, "/");
    assert_eq!(root.len(), 21);
    assert!(root.contains(&"newfile".to_string()) && root.contains(&"second-bud".to_string()));
    for gone in ["hello.txt", "tmpfile", "torn"] {
        assert!(!root.contains(&gone.to_string()), "{gone}");
        assert!(stat(fs, dev, &format!("/{gone}")).is_err());
    }
    // The new file, its attributes and its xattr.
    let content = lcg(5000, 9);
    assert_eq!(read(fs, dev, "/newfile"), content);
    assert_eq!(read(fs, dev, "/second-bud"), content);
    let a = attrs(fs, dev, "/newfile");
    assert_eq!((a.inode, a.mode, a.uid, a.gid), (5000, 0o640, 7, 8));
    assert_eq!((a.size, a.mtime), (5000, 1_234_567_890));
    let x = fs.xattrs(dev, "/newfile").unwrap();
    assert_eq!(x.len(), 1);
    assert_eq!(
        (x[0].name.as_str(), &x[0].value[..]),
        ("user.journal", &b"jv!"[..])
    );
    // The truncated file: shorter, and nothing of the old tail left.
    let big = lines(12000);
    assert_eq!(read(fs, dev, "/big.txt"), big[..10000]);
    let a = attrs(fs, dev, "/big.txt");
    assert_eq!((a.size, a.mode), (10000, 0o4755));
    // Colliding names: the removed one is gone, its twin intact; the
    // re-pointed one reads the new file, its twin intact.
    assert_eq!(
        names(fs, dev, "/coll"),
        [
            "c-97zrogw",
            "c-ecn9i6s",
            "c-mp6iwx5",
            "sameA",
            "sameB",
            "sameC"
        ]
    );
    assert!(stat(fs, dev, "/coll/c-vwouoge").is_err());
    assert_eq!(read(fs, dev, "/coll/c-ecn9i6s"), b"c-ecn9i6s\n");
    assert_eq!(read(fs, dev, "/coll/c-mp6iwx5"), content);
    assert_eq!(read(fs, dev, "/coll/c-97zrogw"), b"c-97zrogw\n");
    // The replaced root inode.
    assert_eq!(attrs(fs, dev, "/").mtime, 2_000_000_000);
    // Data past the inode's size counts only after an unclean unmount.
    if unclean {
        let mut want = vec![0u8; 4096];
        want.extend_from_slice(b"late data");
        assert_eq!(attrs(fs, dev, "/empty").size, 4105);
        assert_eq!(read(fs, dev, "/empty"), want);
    } else {
        assert_eq!(attrs(fs, dev, "/empty").size, 0);
    }
    // Everything the journal did not touch.
    assert_eq!(read(fs, dev, "/random.bin"), lcg(10000, 1));
    assert_eq!(names(fs, dev, "/many").len(), 300);
    assert_eq!(read(fs, dev, "/many/f123"), b"file 123\n");
    assert_eq!(read(fs, dev, "/dir/sub/deep/file"), b"deep\n");
    assert_eq!(fs.read_symlink(dev, "/link").unwrap(), "hello.txt");
}

#[test]
fn journal_replay() {
    let img = journaled(None, image(LZO));
    let (mut fs, mut dev) = open(img.clone());
    check_journaled(&mut fs, &mut dev, false);

    let mut dirty = img.clone();
    set_master_flags(&mut dirty, 1, 0);
    let (mut fs, mut dev) = open(dirty);
    check_journaled(&mut fs, &mut dev, true);

    // The same journal on the stored-data image (other node positions).
    let (mut fs, mut dev) = open(journaled(None, image(NONE)));
    check_journaled(&mut fs, &mut dev, false);

    // A log whose commit start node belongs to another commit is not
    // replayed over this index.
    let mut stale = img;
    for off in masters(&stale) {
        let cmt = le64(&stale, off + 32) + 1;
        stale[off + 32..off + 40].copy_from_slice(&cmt.to_le_bytes());
        fix_node(&mut stale, off);
    }
    assert!(try_open(stale, Options::default()).is_err());
}

#[test]
fn orphans_are_dropped() {
    let base = image(LZO);
    let (mut fs, mut dev) = open(base.clone());
    let empty = attrs(&mut fs, &mut dev, "/empty").inode;
    let hello = attrs(&mut fs, &mut dev, "/hello.txt").inode;
    let leb = le32(&base, 36) as usize;
    let orph = (3 + le32(&base, 56) + le32(&base, 60)) as usize * leb;
    assert!(base[orph..orph + leb].iter().all(|&b| b == 0xff));
    let cmt_no = le64(&base, masters(&base)[0] + 32);

    // `/empty` was unlinked while open and a commit happened: its inode
    // is in the index with a link count of 0, its name is gone (here:
    // removed by the journal), and the orphan area lists it. `/hello.txt`
    // is listed too but is still linked.
    let mut j = Journal::new(grow(base), None);
    let node = dent_node(j.sq(), T_DENT, 1, b"empty", 0, 0);
    j.bud(&[node], false);
    let mut img = j.img;
    let at = nodes(&img)
        .into_iter()
        .filter(|n| n.1 == T_INO && le32(&img, n.0 + 24) == empty && le32(&img, n.0 + 28) == 0)
        .max_by_key(|n| n.3)
        .unwrap()
        .0;
    img[at + 92..at + 96].copy_from_slice(&0u32.to_le_bytes());
    fix_node(&mut img, at);
    let mut body = Vec::new();
    body.extend_from_slice(&(cmt_no | 1 << 63).to_le_bytes());
    body.extend_from_slice(&u64::from(empty).to_le_bytes());
    body.extend_from_slice(&u64::from(hello).to_le_bytes());
    let mut orphan = mk_node(T_ORPH, 1, &body);
    pad_to(&mut orphan, 512);
    img[orph..orph + orphan.len()].copy_from_slice(&orphan);

    // The master node says "no orphans": the area is not even read.
    let (fs, mut dev) = open(img.clone());
    assert!(fs.orphans().is_empty());
    assert!(!names(&fs, &mut dev, "/").contains(&"empty".to_string()));

    set_master_flags(&mut img, 1, 2);
    let (mut fs, mut dev) = open(img);
    assert_eq!(fs.orphans(), [u64::from(empty)]);
    assert!(!names(&fs, &mut dev, "/").contains(&"empty".to_string()));
    assert_eq!(read(&fs, &mut dev, "/hello.txt"), b"hello ubifs\n");
    assert_eq!(attrs(&mut fs, &mut dev, "/hello.txt").inode, hello);
}

#[test]
fn newest_valid_master_node_counts() {
    let base = image(LZO);
    let leb = le32(&base, 36) as usize;
    let all = masters(&base);
    assert_eq!(all, [leb, 2 * leb]);

    // First copy damaged: the second serves. Both damaged: no mount.
    let mut img = base.clone();
    img[leb + 100] ^= 1;
    let (fs, mut dev) = open(img.clone());
    assert_eq!(read(&fs, &mut dev, "/hello.txt"), b"hello ubifs\n");
    img[2 * leb + 100] ^= 1;
    assert!(try_open(img, Options::default()).is_err());

    // A later master node appended to the first eraseblock supersedes
    // both older ones.
    let mut img = base.clone();
    let mut newer = img[leb..leb + 512].to_vec();
    let (sqnum, flags) = (le64(&newer, 8) + 1000, le32(&newer, 40) | 1);
    newer[8..16].copy_from_slice(&sqnum.to_le_bytes());
    newer[40..44].copy_from_slice(&flags.to_le_bytes());
    fix_node(&mut newer, 0);
    img[leb + 512..leb + 1024].copy_from_slice(&newer);
    let (fs, _) = open(img);
    assert!(fs.info().unclean);
    let (fs, _) = open(base);
    assert!(!fs.info().unclean);
}

// ----------------------------------------------------------------------
// Authentication
// ----------------------------------------------------------------------

#[test]
fn authenticated_offline_signed() {
    for (zst, algo) in [
        (AUTH_SHA256, HashAlgorithm::Sha256),
        (AUTH_SHA512, HashAlgorithm::Sha512),
    ] {
        let base = image(zst);
        // Readable without any key.
        let (mut fs, mut dev) = open(base.clone());
        assert_eq!(fs.info().authentication, Authentication::Unverified(algo));
        check_small_tree(&mut fs, &mut dev);

        // With a key the hash tree is checked from the superblock's
        // hash of the master node down to every node read. (The image
        // carries no HMAC yet, so any key will do.)
        let keyed = || Options {
            auth_key: Some(b"any key".to_vec()),
            ..Options::default()
        };
        let (mut fs, mut dev) = try_open(base.clone(), keyed()).unwrap();
        assert_eq!(
            fs.info().authentication,
            Authentication::OfflineSigned(algo)
        );
        check_small_tree(&mut fs, &mut dev);

        // Tampering that keeps every CRC valid: unnoticed without the
        // key, an error with it.
        let all = nodes(&base);
        let tamper = |ty: u8, pick: usize, byte: usize| {
            let n = all.iter().filter(|n| n.1 == ty).nth(pick).unwrap();
            let mut img = base.clone();
            img[n.0 + byte] ^= 0x20;
            fix_node(&mut img, n.0);
            img
        };
        // A data node of text.txt (LZO literal run: text changes).
        let data = all.iter().filter(|n| n.1 == T_DATA).count();
        let mut noticed = 0;
        for pick in 0..data {
            let img = tamper(T_DATA, pick, 60);
            let (fs, mut dev) = try_open(img, keyed()).unwrap();
            let mut out = Vec::new();
            let failed = ["/d/text.txt", "/d/random.bin"].iter().any(|p| {
                fs.open_file_reader(&mut dev, p)
                    .and_then(|mut r| r.read_to_end(&mut out).map_err(Error::Io))
                    .is_err()
            });
            noticed += usize::from(failed);
        }
        assert!(noticed >= data - 6, "{noticed} of {data}");
        // An inode (owner field), a directory entry (target inode), an
        // index node (a branch offset is not touched; a hash byte is).
        let img = tamper(T_INO, 0, 96);
        assert!(try_open(img.clone(), Options::default()).is_ok());
        let res = try_open(img, keyed()).and_then(|(fs, mut dev)| walk_all(&fs, &mut dev));
        assert!(res.is_err());
        let img = tamper(T_DENT, 0, 52);
        let res = try_open(img, keyed()).and_then(|(fs, mut dev)| walk_all(&fs, &mut dev));
        assert!(res.is_err());
        // The master node: the superblock's hash of it
        // no longer matches.
        let mut img = base.clone();
        for off in masters(&img) {
            img[off + 80] ^= 1; // total_free
            fix_node(&mut img, off);
        }
        assert!(try_open(img.clone(), Options::default()).is_ok());
        let err = try_open(img, keyed()).err().unwrap();
        assert!(err.to_string().contains("master node"), "{err}");
    }

    // A key for a file system that is not authenticated is refused.
    let err = try_open(
        image(LZO),
        Options {
            auth_key: Some(vec![1; 32]),
            ..Options::default()
        },
    )
    .err()
    .unwrap();
    assert!(matches!(err, Error::InvalidArgument(_)));
}

/// Read every file, link and xattr below the root; the first error ends
/// the walk.
fn walk_all(fs: &Ubifs, dev: &mut MemoryBackend) -> fstool::Result<()> {
    let mut stack = vec![String::from("/")];
    while let Some(dir) = stack.pop() {
        for e in fs.list_path(dev, &dir)? {
            let path = format!("{dir}{}", e.name);
            fs.xattrs(dev, &path)?;
            match e.kind {
                EntryKind::Dir => stack.push(path + "/"),
                EntryKind::Regular => {
                    let mut out = Vec::new();
                    fs.open_file_reader(dev, &path)?.read_to_end(&mut out)?;
                }
                EntryKind::Symlink => {
                    fs.read_symlink(dev, &path)?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Turn an offline-signed image into what the kernel makes of it on the
/// first mount with `key`: HMACs in the superblock and the master nodes.
fn hmac_image(mut img: Vec<u8>, key: &[u8]) -> Vec<u8> {
    let hmac = |parts: &[&[u8]]| {
        let mut mac = Hmac::<Sha256>::new(key);
        for p in parts {
            mac.update(p);
        }
        mac.finalize()
    };
    let wkm = hmac(&[b"UBIFS"]);
    img[192..224].copy_from_slice(wkm.as_ref());
    let sb = hmac(&[&img[8..128], &img[160..4096]]);
    img[128..160].copy_from_slice(sb.as_ref());
    fix_node(&mut img, 0);
    for off in masters(&img) {
        let m = hmac(&[&img[off + 8..off + 296], &img[off + 328..off + 512]]);
        img[off + 296..off + 328].copy_from_slice(m.as_ref());
        fix_node(&mut img, off);
    }
    img
}

#[test]
fn authenticated_with_hmac() {
    let key = b"an hmac key of some length";
    let keyed = |k: &[u8]| Options {
        auth_key: Some(k.to_vec()),
        ..Options::default()
    };
    let base = hmac_image(grow(image(AUTH_SHA256)), key);

    let (mut fs, mut dev) = try_open(base.clone(), keyed(key)).unwrap();
    assert_eq!(
        fs.info().authentication,
        Authentication::Verified(HashAlgorithm::Sha256)
    );
    assert_eq!(fs.hash_algorithm_name(), Some("sha256"));
    check_small_tree(&mut fs, &mut dev);
    // Still readable without the key; refused with another one.
    let (mut fs, mut dev) = open(base.clone());
    check_small_tree(&mut fs, &mut dev);
    let err = try_open(base.clone(), keyed(b"another key")).err().unwrap();
    assert!(matches!(err, Error::InvalidArgument(_)), "{err}");

    // Superblock and master node are covered by their HMACs.
    let mut img = base.clone();
    img[44] ^= 1; // max_leb_cnt
    fix_node(&mut img, 0);
    assert!(try_open(img.clone(), Options::default()).is_ok());
    let err = try_open(img, keyed(key)).err().unwrap();
    assert!(err.to_string().contains("superblock"), "{err}");
    let mut img = base.clone();
    for off in masters(&img) {
        img[off + 80] ^= 1; // total_free
        fix_node(&mut img, off);
    }
    let err = try_open(img, keyed(key)).err().unwrap();
    assert!(err.to_string().contains("master node"), "{err}");
    // The root index node is covered by the master node's hash of it.
    let root = nodes(&base)
        .into_iter()
        .filter(|n| n.1 == 9)
        .max_by_key(|n| n.3)
        .unwrap();
    let mut img = base.clone();
    img[root.0 + root.2 - 1] ^= 1;
    fix_node(&mut img, root.0);
    assert!(try_open(img.clone(), Options::default()).is_ok());
    assert!(try_open(img, keyed(key)).is_err());

    // A journal whose buds end in authentication nodes.
    let small_journal = |authenticate_last: bool| {
        let mut j = Journal::new(base.clone(), Some(key));
        let a = vec![
            ino_node(
                j.sq(),
                Ino {
                    inum: 900,
                    mode: S_IFREG | 0o600,
                    nlink: 1,
                    size: 4,
                    mtime: 5,
                    data: &[],
                },
            ),
            data_node(j.sq(), 900, 0, b"auth"),
            dent_node(j.sq(), T_DENT, 1, b"journaled", 900, 0),
        ];
        j.bud(&a, true);
        let b = vec![dent_node(j.sq(), T_DENT, 1, b"later", 900, 0)];
        let at = j.bud(&b, authenticate_last);
        (j.img, at)
    };
    let (img, second_bud) = small_journal(true);
    let (fs, mut dev) = try_open(img.clone(), keyed(key)).unwrap();
    assert_eq!(read(&fs, &mut dev, "/journaled"), b"auth");
    assert_eq!(read(&fs, &mut dev, "/later"), b"auth");
    assert_eq!(fs.info().journal_nodes, 4);
    let (fs, mut dev) = open(img.clone());
    assert_eq!(read(&fs, &mut dev, "/later"), b"auth");
    // A journal node altered (CRC repaired): its HMAC no longer fits.
    let mut bad = img.clone();
    bad[second_bud + 40] ^= 1; // the entry's target inode
    fix_node(&mut bad, second_bud);
    assert!(try_open(bad.clone(), Options::default()).is_ok());
    let err = try_open(bad, keyed(key)).err().unwrap();
    assert!(err.to_string().contains("journal"), "{err}");
    // Nodes of the last bud that no authentication node covers (power
    // loss) are dropped with the key, and taken as they are without it.
    let (img, _) = small_journal(false);
    let (fs, mut dev) = try_open(img.clone(), keyed(key)).unwrap();
    assert_eq!(read(&fs, &mut dev, "/journaled"), b"auth");
    assert!(fs.open_file_reader(&mut dev, "/later").is_err());
    assert_eq!(fs.info().journal_nodes, 3);
    let (fs, mut dev) = open(img);
    assert_eq!(read(&fs, &mut dev, "/later"), b"auth");
}

// ----------------------------------------------------------------------
// UBIFS inside UBI
// ----------------------------------------------------------------------

fn check_ubi_tree(fs: &mut Ubifs, dev: &mut dyn BlockDevice) {
    assert_eq!(names(fs, dev, "/"), ["d", "hello.txt", "link"]);
    assert_eq!(read(fs, dev, "/hello.txt"), b"hello ubifs\n");
    assert_eq!(read(fs, dev, "/d/text.txt"), lines(2000));
    assert_eq!(fs.read_symlink(dev, "/link").unwrap(), "d/text.txt");
}

#[test]
fn ubifs_in_ubi_volumes() {
    // Through the block layer: a volume is a device.
    let ubi = Ubi::open(Box::new(MemoryBackend::from_bytes(image(UBI_NAND)))).unwrap();
    let mut vol = ubi.volume_by_name("rootfs").unwrap();
    assert!(ubifs::probe(&mut vol).unwrap());
    let mut fs = Ubifs::open(&mut vol).unwrap();
    assert_eq!(fs.info().leb_size, 15872);
    check_ubi_tree(&mut fs, &mut vol);
    // A second UBIFS volume open at the same time, and non-UBIFS ones.
    let mut second = ubi.volume(7).unwrap();
    let fs2 = Ubifs::open(&mut second).unwrap();
    assert!(names(&fs2, &mut second, "/").is_empty());
    check_ubi_tree(&mut fs, &mut vol);
    for id in [1, 4, 9] {
        let mut other = ubi.volume(id).unwrap();
        assert!(!ubifs::probe(&mut other).unwrap());
        assert!(Ubifs::open(&mut other).is_err());
    }

    for (zst, compr, leb) in [(UBI_NOR, "zlib", 65408), (UBI_2K, "zstd", 126976)] {
        let ubi = Ubi::open(Box::new(MemoryBackend::from_bytes(image(zst)))).unwrap();
        let mut vol = ubi.volume(ubi.volumes()[0].id).unwrap();
        let mut fs = Ubifs::open(&mut vol).unwrap();
        assert_eq!((fs.info().default_compr, fs.info().leb_size), (compr, leb));
        check_ubi_tree(&mut fs, &mut vol);
    }

    // Directly on the UBI image: the first UBIFS volume, or a named one.
    let mut dev = MemoryBackend::from_bytes(image(UBI_NAND));
    assert!(!ubifs::probe(&mut dev).unwrap());
    let mut fs = Ubifs::open(&mut dev).unwrap();
    assert_eq!(fs.ubi_volume().unwrap().name, "rootfs");
    check_ubi_tree(&mut fs, &mut dev);
    let named = |name: &str| Options {
        ubi_volume: Some(name.to_string()),
        ..Options::default()
    };
    let fs = Ubifs::open_with(&mut dev, named("second fs")).unwrap();
    assert_eq!(fs.ubi_volume().unwrap().id, 7);
    assert!(names(&fs, &mut dev, "/").is_empty());
    assert!(Ubifs::open_with(&mut dev, named("kernel")).is_err());
    assert!(matches!(
        Ubifs::open_with(&mut dev, named("nope")),
        Err(Error::InvalidArgument(_))
    ));
    let mut dev = MemoryBackend::from_bytes(image(UBI_NOR));
    let mut fs = Ubifs::open(&mut dev).unwrap();
    assert_eq!(fs.ubi_volume().unwrap().name, "nor-fs");
    check_ubi_tree(&mut fs, &mut dev);
}

// ----------------------------------------------------------------------
// Robustness
// ----------------------------------------------------------------------

/// Open and read everything, bounded; errors are fine, panics, hangs and
/// runaway allocations are not.
fn exercise(bytes: Vec<u8>, opts: &Options) {
    let mut dev = MemoryBackend::from_bytes(bytes);
    let _ = ubifs::probe(&mut dev);
    let Ok(mut fs) = Ubifs::open_with(&mut dev, opts.clone()) else {
        return;
    };
    let _ = fs.info();
    let _ = fstool::fs::Filesystem::statfs(&mut fs, &mut dev);
    let mut stack = vec![(String::from("/"), 0)];
    let mut seen = 0;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs.list_path(&mut dev, &dir) else {
            continue;
        };
        for e in entries {
            seen += 1;
            if seen > 60 {
                return;
            }
            let path = format!("{dir}{}", e.name);
            let _ = stat(&mut fs, &mut dev, &path);
            let _ = fs.xattrs(&mut dev, &path);
            let _ = fs.encryption_policy(&mut dev, &path);
            match e.kind {
                EntryKind::Dir if depth < 6 => stack.push((path + "/", depth + 1)),
                EntryKind::Symlink => {
                    let _ = fs.read_symlink(&mut dev, &path);
                }
                EntryKind::Regular => {
                    if let Ok(mut r) = fs.open_file_reader(&mut dev, &path) {
                        // A damaged inode may claim any size.
                        let mut buf = vec![0u8; 64 * 1024];
                        for _ in 0..4 {
                            if !matches!(r.read(&mut buf), Ok(n) if n > 0) {
                                break;
                            }
                        }
                        let _ = r.seek(SeekFrom::End(-1));
                        let _ = r.read(&mut buf[..8]);
                    }
                }
                _ => {}
            }
        }
    }
}

#[test]
fn truncated_images_never_panic() {
    let plain = Options::default();
    let img = image(AUTH_SHA256);
    for len in (0..img.len()).step_by(1499) {
        exercise(img[..len].to_vec(), &plain);
    }
    for len in [
        1, 23, 24, 25, 4095, 4096, 4097, 15871, 15872, 15873, 31744, 47616,
    ] {
        exercise(img[..len].to_vec(), &plain);
    }
    let img = journaled(None, image(LZO));
    for len in (0..img.len()).step_by(7919) {
        exercise(img[..len].to_vec(), &plain);
    }
    let img = image(ENC_CBC);
    let keyed = with_key(CBC_DESCRIPTOR);
    for len in (0..img.len()).step_by(4999) {
        exercise(img[..len].to_vec(), &keyed);
    }
    let img = image(UBI_NAND);
    for len in (0..img.len()).step_by(9973) {
        exercise(img[..len].to_vec(), &plain);
    }
}

/// Damage bytes of every node of `img`, repairing the node CRC so the
/// damaged field is actually parsed. `stride` thins the positions out.
fn corrupt_nodes(img: &[u8], opts: &Options, stride: usize, skip_data: bool) {
    for (off, ty, len, _) in nodes(img) {
        // Past the fixed part, data nodes and inline data are payload.
        let span = match ty {
            T_DATA if skip_data => 48,
            T_DATA => 64,
            6 => 330,
            T_MST => 370,
            _ => len.min(400),
        };
        let mut i = 8 + (off / 8) % stride;
        while i < span {
            for v in [0xff, img[off + i] ^ 1] {
                if img[off + i] == v {
                    continue;
                }
                let mut m = img.to_vec();
                m[off + i] = v;
                fix_node(&mut m, off);
                exercise(m, opts);
            }
            i += stride;
        }
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    let plain = Options::default();
    // Without CRC repair: superblock, master and the first main-area
    // nodes simply fail their checks.
    let img = image(AUTH_SHA256);
    for at in (0..img.len()).step_by(977) {
        let mut m = img.clone();
        m[at] ^= 0x41;
        exercise(m, &plain);
    }
    // With CRC repair, on every kind of image.
    corrupt_nodes(&img, &plain, 23, true);
    let keyed = Options {
        auth_key: Some(vec![7; 16]),
        ..Options::default()
    };
    corrupt_nodes(&img, &keyed, 61, true);
    corrupt_nodes(&image(AUTH_SHA512), &plain, 67, true);
    corrupt_nodes(&image(ENC_CBC), &with_key(CBC_DESCRIPTOR), 37, false);
    corrupt_nodes(&image(ENC_CBC), &plain, 97, true);
    corrupt_nodes(&image(BIG_LPT), &plain, 41, false);
    let journal = journaled(None, image(ZSTD));
    // Only the journal part (log and buds) and the masters of the big
    // image; its index is the same structure as above.
    let leb = le32(&journal, 36) as usize;
    let tail = journal.len() - 2 * leb;
    let mut cut = vec![0u8; tail];
    cut.extend_from_slice(&journal[tail..]);
    for (off, _, len, _) in nodes(&cut)
        .into_iter()
        .chain(nodes(&journal[..8 * leb]).into_iter().filter(|n| n.1 != 6))
    {
        let mut i = 8;
        while i < len.min(200) {
            for v in [0xff, 0x04] {
                let mut m = journal.clone();
                if m[off + i] != v {
                    m[off + i] = v;
                    fix_node(&mut m, off);
                    exercise(m, &plain);
                }
            }
            i += 17;
        }
    }
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    // A bare UBIFS image, then a whole UBI image holding UBIFS volumes.
    for img in [
        image(include_bytes!("ubifs_none.img.zst")),
        image(include_bytes!("ubi_nand.img.zst")),
    ] {
        let mut dev = fstool::block::MemoryBackend::from_bytes(img);
        assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Ubifs);
        let mut any = AnyFs::open(&mut dev).unwrap();
        assert_eq!(any.kind_string(), "ubifs");
        assert!(!any.list(&mut dev, "/").unwrap().is_empty());
    }
}
#[test]
fn kernel_written_unclean_journal_and_orphan() {
    let raw = image(include_bytes!("ubifs_kernel_unclean.img.zst"));
    let ubi = Ubi::open(Box::new(MemoryBackend::from_bytes(raw))).unwrap();
    let mut volume = ubi.volume_by_name("fixture").unwrap();
    let mut fs = Ubifs::open(&mut volume).unwrap();
    let info = fs.info();
    assert!(info.unclean);
    assert!(info.journal_buds > 0);
    assert!(!fs.orphans().is_empty());
    let mut root = names(&fs, &mut volume, "/");
    root.sort();
    assert_eq!(root, ["after", "base.txt", "seed.txt"]);
    assert_eq!(read(&fs, &mut volume, "/base.txt"), b"stable base file\n");
    assert_eq!(
        read(&fs, &mut volume, "/after/journal.txt"),
        b"unclean journal bytes\n"
    );
    assert!(stat(&mut fs, &mut volume, "/open-unlinked.txt").is_err());
}
