//! QNX EFS (FFS3) reader tests.
//!
//! Fixtures (built by `tests/qnx_efs_mkfixtures.sh`, which records every
//! tool, version and command):
//!
//! * `qnx_efs_qnx.img.zst`: written by QNX itself (`devf-ram`, then files
//!   created, overwritten, renamed, moved, chmod-ed and removed on the
//!   mounted filesystem). It is `tests/qnx_efs/test_data/test_image.bin` of
//!   NetherlandsForensicInstitute/qnxmount @ 11c8a7f (Apache-2.0), unmodified.
//!   `QNX_TREE` below is the listing of the `test_image.tar.gz` that QNX's
//!   `tar` wrote next to it (path, type, mode, uid, gid, mtime, size, CRC-32
//!   of the content, link target).
//! * `qnx_efs_le.img.zst`, `qnx_efs_be.img.zst`: little- and big-endian
//!   images from `mkefs` (bigunclemax/mkxfs @ c39802e, the Linux port of the
//!   openqnx `mkxfs`), 32 KiB units, one spare, with two files run through
//!   the openqnx `deflate` utility (the flashcmp container): `-t 1 -b 4K`
//!   (LZO) and `-t 2 -b 8K` (UCL). An independent reader (charpy4n6/qnxprobe
//!   @ 8ec9f8a, MIT) extracts the same eight regular files with the same
//!   sizes from both images.
//!
//! Hand-made variants (no tool produces them) are derived in the tests by
//! moving, copying and erasing whole units of the mkefs image.

#![cfg(all(feature = "qnx-efs", feature = "zstd"))]

use fstool::block::MemoryBackend;
use fstool::compression::{Algo, decompress};
use fstool::fs::qnx_efs::{self, Options, QnxEfs};
use fstool::fs::{EntryKind, Filesystem};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

type Row = (
    &'static str,
    char,
    u16,
    u32,
    u32,
    u32,
    u64,
    u32,
    &'static str,
);

#[rustfmt::skip]
const QNX_TREE: &[Row] = &[
    ("copy_of_directory_2", 'd', 0o775, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2", 'd', 0o775, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/another_owner", 'f', 0o664, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/descending", 'f', 0o764, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/executable", 'f', 0o111, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/full_permission", 'f', 0o777, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/read_only", 'f', 0o444, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/root_only", 'f', 0o700, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/standard_file", 'f', 0o664, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/the_weird_one", 'f', 0o2, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_1", 'd', 0o775, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_1/directory_1_1", 'd', 0o775, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_1/directory_1_1/message.txt", 'f', 0o664, 0, 0, 1660881399, 28, 0x04c4113d, ""),
    ("directory_1/link_message.txt", 'l', 0o777, 0, 0, 1660881399, 0, 0x00000000, "directory_1_1/message.txt"),
    ("directory_2", 'd', 0o775, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_2/another_owner", 'f', 0o664, 99, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_2/descending", 'f', 0o764, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_2/executable", 'f', 0o111, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_2/full_permission", 'f', 0o777, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_2/read_only", 'f', 0o444, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_2/root_only", 'f', 0o700, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_2/standard_file", 'f', 0o664, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("directory_2/the_weird_one", 'f', 0o2, 0, 0, 1660881399, 0, 0x00000000, ""),
    ("link_directory_2", 'l', 0o777, 0, 0, 1660881399, 0, 0x00000000, "../directory_2"),
    ("link_link_message.txt", 'l', 0o777, 0, 0, 1660881399, 0, 0x00000000, "directory_1/link_message.txt"),
    ("this_file_is_a_copy", 'f', 0o664, 0, 0, 1660881399, 16, 0xbb06466d, ""),
    ("this_file_is_large", 'f', 0o664, 0, 0, 1660881399, 16384, 0x4a660287, ""),
    ("this_file_is_moved", 'f', 0o664, 0, 0, 1660881399, 100, 0x98672040, ""),
    ("this_file_is_renamed", 'f', 0o664, 0, 0, 1660881399, 100, 0x0fc24a1b, ""),
    ("this_file_is_small", 'f', 0o664, 0, 0, 1660881399, 16, 0x0b3b0016, ""),
    ("this_is_a_fifo", 'p', 0o664, 0, 0, 1660881399, 0, 0x00000000, ""),
];

const UNIT: usize = 32 * 1024;

fn image(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(format!("qnx_efs_{name}.img.zst"));
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    decompress(Algo::Zstd, &raw, 16 << 20).expect("fixture decompresses")
}

fn open(bytes: Vec<u8>) -> (QnxEfs, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes);
    assert!(qnx_efs::probe(&mut dev).unwrap());
    (QnxEfs::open(&mut dev).unwrap(), dev)
}

fn read(fs: &mut QnxEfs, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.read_file(dev, Path::new(path))
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// Every path below the root with its type.
fn walk(fs: &mut QnxEfs, dev: &mut MemoryBackend) -> BTreeMap<String, EntryKind> {
    let mut out = BTreeMap::new();
    let mut todo = vec![String::new()];
    while let Some(dir) = todo.pop() {
        for e in fs.list(dev, Path::new(&format!("/{dir}"))).unwrap() {
            let path = if dir.is_empty() {
                e.name.clone()
            } else {
                format!("{dir}/{}", e.name)
            };
            if e.kind == EntryKind::Dir {
                todo.push(path.clone());
            }
            assert!(out.insert(path, e.kind).is_none(), "duplicate entry");
        }
    }
    out
}

fn big() -> Vec<u8> {
    (0..5000)
        .flat_map(|i| format!("{i:07}\n").into_bytes())
        .collect()
}

fn random() -> Vec<u8> {
    let mut s = 12345u32;
    (0..3000)
        .map(|_| {
            s = s.wrapping_mul(69069).wrapping_add(1);
            (s >> 16) as u8
        })
        .collect()
}

fn plain() -> Vec<u8> {
    (0..3000)
        .flat_map(|i| format!("compress me {i:05}\n").into_bytes())
        .collect()
}

fn long_name() -> String {
    format!("{}end", "long-name-".repeat(20))
}

#[test]
fn qnx_written_image_matches_the_tar_qnx_made_of_it() {
    let (mut fs, mut dev) = open(image("qnx"));
    assert_eq!(fs.mountpoint(), "/mnt/test123");
    assert_eq!(fs.unit_size(), 128 * 1024);
    assert_eq!(fs.unit_counts(), (4, 1));
    assert!(!fs.is_big_endian());

    // Exactly the tar's entries: the removed file, the old names of the
    // renamed and moved ones and every superseded entry are gone.
    let tree = walk(&mut fs, &mut dev);
    let want: Vec<&str> = QNX_TREE.iter().map(|r| r.0).collect();
    assert_eq!(tree.keys().map(String::as_str).collect::<Vec<_>>(), want);

    for &(path, ty, mode, uid, gid, mtime, size, crc, target) in QNX_TREE {
        let a = fs.getattr(&mut dev, Path::new(path)).unwrap();
        let kind = match ty {
            'd' => EntryKind::Dir,
            'l' => EntryKind::Symlink,
            'p' => EntryKind::Fifo,
            _ => EntryKind::Regular,
        };
        assert_eq!(a.kind, kind, "{path}");
        assert_eq!(tree[path], kind, "{path}");
        assert_eq!((a.mode, a.uid, a.gid), (mode, uid, gid), "{path}");
        assert_eq!((a.mtime, a.ctime), (mtime, mtime), "{path}");
        match ty {
            'f' => {
                assert_eq!(a.size, size, "{path}");
                let data = read(&mut fs, &mut dev, path);
                assert_eq!(data.len() as u64, size, "{path}");
                assert_eq!(fstool::crc::crc32(&data), crc, "{path}");
            }
            'l' => {
                let got = Filesystem::read_symlink(&mut fs, &mut dev, Path::new(path)).unwrap();
                assert_eq!(got, Path::new(target), "{path}");
            }
            _ => {}
        }
    }
    // Listing sizes agree with the files.
    let root = fs.list(&mut dev, Path::new("/")).unwrap();
    let large = root
        .iter()
        .find(|e| e.name == "this_file_is_large")
        .unwrap();
    assert_eq!(large.size, 16384);
    assert!(
        fs.getattr(&mut dev, Path::new("/this_file_is_removed"))
            .is_err()
    );
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!((st.block_size, st.blocks, st.name_max), (131072, 3, 255));
}

fn check_mkefs(mut fs: QnxEfs, mut dev: MemoryBackend) {
    let tree = walk(&mut fs, &mut dev);
    let long = long_name();
    let mut want = vec![
        ("big.txt", EntryKind::Regular),
        ("empty", EntryKind::Dir),
        ("hello.txt", EntryKind::Regular),
        ("link", EntryKind::Symlink),
        (long.as_str(), EntryKind::Regular),
        ("lzo.txt", EntryKind::Regular),
        ("rand.bin", EntryKind::Regular),
        ("sub", EntryKind::Dir),
        ("sub/deep", EntryKind::Dir),
        ("sub/deep/leaf", EntryKind::Regular),
        ("sub/pipe", EntryKind::Fifo),
        ("ucl.txt", EntryKind::Regular),
        ("zero", EntryKind::Regular),
    ];
    want.sort_by_key(|w| w.0);
    let got: Vec<_> = tree.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    assert_eq!(got, want);

    assert_eq!(read(&mut fs, &mut dev, "/hello.txt"), b"hello efs\n");
    assert_eq!(read(&mut fs, &mut dev, "/zero"), b"");
    // 40000 bytes: three extents (mkefs caps one at 16 KiB) in two units.
    assert_eq!(read(&mut fs, &mut dev, "/big.txt"), big());
    assert_eq!(read(&mut fs, &mut dev, "/rand.bin"), random());
    assert_eq!(read(&mut fs, &mut dev, "/sub/deep/leaf"), b"nested\n");
    assert_eq!(read(&mut fs, &mut dev, &format!("/{long}")), b"long\n");
    assert_eq!(
        Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/link")).unwrap(),
        Path::new("sub/deep/leaf")
    );
    assert!(fs.list(&mut dev, Path::new("/empty")).unwrap().is_empty());

    let a = fs.getattr(&mut dev, Path::new("/zero")).unwrap();
    assert_eq!((a.mode, a.uid, a.gid, a.size), (0o600, 1000, 100, 0));
    assert_eq!(
        (a.mtime, a.ctime, a.nlink),
        (1_700_000_000, 1_700_000_000, 1)
    );
    let a = fs.getattr(&mut dev, Path::new("/big.txt")).unwrap();
    assert_eq!((a.mode, a.size, a.blocks), (0o755, 40000, 79));
    let a = fs.getattr(&mut dev, Path::new("/empty")).unwrap();
    assert_eq!(
        (a.kind, a.mode, a.uid, a.gid),
        (EntryKind::Dir, 0o750, 7, 8)
    );
    assert_eq!(a.nlink, 2);
    let a = fs.getattr(&mut dev, Path::new("/sub/deep/leaf")).unwrap();
    assert_eq!(a.mode, 0o444);
    let a = fs.getattr(&mut dev, Path::new("/sub/pipe")).unwrap();
    assert_eq!((a.kind, a.mode, a.size), (EntryKind::Fifo, 0o622, 0));
    let a = fs.getattr(&mut dev, Path::new("/link")).unwrap();
    assert_eq!((a.kind, a.size), (EntryKind::Symlink, 13));
    // Root: itself, its parent link, `empty` and `sub`.
    let a = fs.getattr(&mut dev, Path::new("/")).unwrap();
    assert_eq!((a.kind, a.nlink), (EntryKind::Dir, 4));
    assert_eq!(fs.getattr(&mut dev, Path::new("/sub")).unwrap().nlink, 3);

    // Entries are distinct inodes.
    let root = fs.list(&mut dev, Path::new("/")).unwrap();
    let mut inodes: Vec<u32> = root.iter().map(|e| e.inode).collect();
    inodes.sort_unstable();
    inodes.dedup();
    assert_eq!(inodes.len(), root.len());

    // Seeks across extent and unit boundaries.
    let want = big();
    let mut r = fs.open_file_ro(&mut dev, Path::new("/big.txt")).unwrap();
    assert_eq!(r.len(), 40000);
    for &(pos, len) in &[
        (0usize, 1usize),
        (16000, 1000),
        (32700, 200),
        (39990, 10),
        (1, 39999),
    ] {
        r.seek(SeekFrom::Start(pos as u64)).unwrap();
        let mut buf = vec![0; len];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf, want[pos..pos + len], "at {pos}");
    }
    r.seek(SeekFrom::End(-3)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"99\n");
    r.seek(SeekFrom::Start(50000)).unwrap();
    assert_eq!(r.read(&mut [0; 8]).unwrap(), 0);
    drop(r);

    assert!(fs.read_file(&mut dev, Path::new("/sub")).is_err());
    assert!(Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/hello.txt")).is_err());
    assert!(fs.list(&mut dev, Path::new("/hello.txt")).is_err());
    assert!(fs.getattr(&mut dev, Path::new("/nope")).is_err());
    assert!(fs.getattr(&mut dev, Path::new("/hello.txt/x")).is_err());
}

#[test]
fn mkefs_little_endian() {
    let (fs, dev) = open(image("le"));
    assert!(!fs.is_big_endian());
    assert_eq!(fs.unit_size(), UNIT as u64);
    assert_eq!(fs.unit_counts(), (6, 1));
    assert_eq!(fs.mountpoint(), "");
    check_mkefs(fs, dev);
}

#[test]
fn mkefs_big_endian() {
    let (fs, dev) = open(image("be"));
    assert!(fs.is_big_endian());
    assert_eq!(fs.unit_counts(), (6, 1));
    check_mkefs(fs, dev);
}

fn check_compressed(name: &str, path: &str, stored: usize) {
    let (mut fs, mut dev) = open(image(name));
    let want = plain();
    assert_eq!(want.len(), 54000);
    let a = fs.getattr(&mut dev, Path::new(path)).unwrap();
    assert_eq!(a.size, 54000);
    assert_eq!(a.blocks, stored.div_ceil(512) as u64);
    let listed = fs.list(&mut dev, Path::new("/")).unwrap();
    let e = listed.iter().find(|e| e.name == path[1..]).unwrap();
    assert_eq!(e.size, 54000);
    assert_eq!(read(&mut fs, &mut dev, path), want);

    // Random access lands in the right block.
    let mut r = fs.open_file_ro(&mut dev, Path::new(path)).unwrap();
    for &(pos, len) in &[
        (53990usize, 10usize),
        (4095, 2),
        (8191, 9000),
        (0, 5),
        (30000, 1),
    ] {
        r.seek(SeekFrom::Start(pos as u64)).unwrap();
        let mut buf = vec![0; len];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf, want[pos..pos + len], "at {pos}");
    }
    drop(r);

    // Without decompression the stored stream is the file.
    let mut raw_dev = MemoryBackend::from_bytes(image(name));
    let mut raw = QnxEfs::open_with(&mut raw_dev, Options { decompress: false }).unwrap();
    let body = read(&mut raw, &mut raw_dev, path);
    assert_eq!(body.len(), stored);
    assert!(body.starts_with(b"iwlyfmbp"));
    assert_eq!(
        raw.getattr(&mut raw_dev, Path::new(path)).unwrap().size,
        stored as u64
    );
}

#[test]
fn flashcmp_ucl_is_inflated() {
    check_compressed("le", "/ucl.txt", 8045);
    check_compressed("be", "/ucl.txt", 8045);
}

#[cfg(feature = "lzo")]
#[test]
fn flashcmp_lzo_is_inflated() {
    check_compressed("le", "/lzo.txt", 12858);
    check_compressed("be", "/lzo.txt", 12858);
}

#[cfg(not(feature = "lzo"))]
#[test]
fn flashcmp_lzo_needs_the_codec() {
    let (mut fs, mut dev) = open(image("le"));
    let mut out = Vec::new();
    let err = fs
        .read_file(&mut dev, Path::new("/lzo.txt"))
        .unwrap()
        .read_to_end(&mut out)
        .unwrap_err();
    assert!(err.to_string().contains("lzo"), "{err}");
}

#[test]
fn damaged_flashcmp_streams_are_errors() {
    let base = image("le");
    let at = base
        .windows(8)
        .position(|w| w == b"iwlyfmbp")
        .expect("stream present");
    // Unknown compression type.
    let mut img = base.clone();
    img[at + 14] = 9;
    let (mut fs, mut dev) = open(img);
    let list = fs.list(&mut dev, Path::new("/")).unwrap();
    for name in ["lzo.txt", "ucl.txt"] {
        let Ok(mut r) = fs.read_file(&mut dev, Path::new(name)) else {
            continue;
        };
        let _ = r.read_to_end(&mut Vec::new());
    }
    assert!(list.iter().any(|e| e.name == "hello.txt"));
    // A block chain that runs off the file.
    let mut img = base.clone();
    img[at + 18..at + 20].copy_from_slice(&0xffffu16.to_le_bytes());
    let (mut fs, mut dev) = open(img);
    let list = fs.list(&mut dev, Path::new("/")).unwrap();
    assert_eq!(
        list.iter().find(|e| e.name == "lzo.txt").unwrap().size,
        12858
    );
    assert!(fs.read_file(&mut dev, Path::new("/lzo.txt")).is_err());
    assert_eq!(read(&mut fs, &mut dev, "/hello.txt"), b"hello efs\n");
    // An invalid block size is not a stream at all: the file reads raw.
    let mut img = base;
    img[at + 12..at + 14].copy_from_slice(&1000u16.to_le_bytes());
    let (mut fs, mut dev) = open(img);
    let list = fs.list(&mut dev, Path::new("/")).unwrap();
    assert!(list.iter().any(|e| e.size == 12858 || e.size == 8045));
}

fn unit(img: &[u8], i: usize) -> Vec<u8> {
    img[i * UNIT..(i + 1) * UNIT].to_vec()
}

fn put(img: &mut [u8], i: usize, data: &[u8]) {
    img[i * UNIT..(i + 1) * UNIT].copy_from_slice(data);
}

#[test]
fn units_are_found_by_logical_number() {
    // Reverse the physical order: the spare comes first, logical 1 last.
    let base = image("le");
    let mut img = base.clone();
    for i in 0..6 {
        put(&mut img, i, &unit(&base, 5 - i));
    }
    let (fs, dev) = open(img);
    check_mkefs(fs, dev);
}

#[test]
fn erased_first_unit_is_skipped() {
    // Unit 0 erased, its content moved into the spare's slot.
    let base = image("be");
    let mut img = base.clone();
    put(&mut img, 5, &unit(&base, 0));
    put(&mut img, 0, &vec![0xff; UNIT]);
    let (fs, dev) = open(img);
    check_mkefs(fs, dev);
}

#[test]
fn duplicate_logical_units_resolve_to_the_intact_newer_copy() {
    let base = image("le");
    // "hello efs" lives in logical unit 1 (physical 0).
    let at = base[..UNIT]
        .windows(9)
        .position(|w| w == b"hello efs")
        .unwrap();

    // A reclaim copied unit 0 into the spare (physical 5) and has not yet
    // erased the original: the later copy is the one in force.
    let mut img = base.clone();
    put(&mut img, 5, &unit(&base, 0));
    img[at] = b'J';
    let (mut fs, mut dev) = open(img.clone());
    assert_eq!(read(&mut fs, &mut dev, "/hello.txt"), b"hello efs\n");
    img[at] = b'h';
    img[5 * UNIT + at] = b'J';
    let (mut fs, mut dev) = open(img.clone());
    assert_eq!(read(&mut fs, &mut dev, "/hello.txt"), b"Jello efs\n");

    // A copy whose logical-unit record fails its checksum is not trusted.
    img[5 * UNIT + 16 + 8] ^= 0x01;
    let (mut fs, mut dev) = open(img.clone());
    assert_eq!(read(&mut fs, &mut dev, "/hello.txt"), b"hello efs\n");

    // A higher age wins over position: age the original (and so break its
    // checksum on both, leaving age to decide).
    let mut img = base.clone();
    put(&mut img, 5, &unit(&base, 0));
    img[16 + 8] ^= 0x01;
    img[5 * UNIT + 16 + 8] ^= 0x01;
    img[16 + 4] = 7;
    img[5 * UNIT + at] = b'J';
    let (mut fs, mut dev) = open(img);
    assert_eq!(read(&mut fs, &mut dev, "/hello.txt"), b"hello efs\n");
}

#[test]
fn interrupted_supersede_keeps_the_old_extent() {
    // Clear NO_SUPER on the hello.txt entry (header 4 of unit 0) without
    // writing a replacement: the pointer stays erased.
    let base = image("le");
    let head = UNIT - 32 * 5;
    let mut img = base.clone();
    for copy in 0..3 {
        img[head + 4 * copy] &= !0x04;
    }
    let (fs, dev) = open(img.clone());
    check_mkefs(fs, dev);
    // A pointer to a header that was never written is the same case.
    img[head + 28..head + 32].copy_from_slice(&[5, 0, 200, 0]);
    let (fs, dev) = open(img);
    check_mkefs(fs, dev);
}

#[test]
fn one_damaged_status_copy_is_outvoted() {
    let base = image("le");
    let head = UNIT - 32 * 5;
    for copy in 0..3 {
        let mut img = base.clone();
        img[head + 4 * copy] = 0;
        img[head + 4 * copy + 1] = 0;
        let (fs, dev) = open(img);
        check_mkefs(fs, dev);
    }
}

#[test]
fn probe_rejects_foreign_data() {
    for bytes in [
        Vec::new(),
        vec![0u8; 8],
        vec![0u8; 1 << 16],
        vec![0xffu8; 1 << 16],
        (0..1 << 16).map(|i| (i * 31 % 251) as u8).collect(),
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!qnx_efs::probe(&mut dev).unwrap());
        assert!(QnxEfs::open(&mut dev).is_err());
    }
    // A unit header alone, with no boot record behind it.
    let mut img = image("le");
    img[0x28 + 4..0x28 + 12].fill(0);
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(!qnx_efs::probe(&mut dev).unwrap());
    // FFS2-era revisions are refused, not misread.
    let mut img = image("le");
    img[0x28 + 2] = 2;
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(!qnx_efs::probe(&mut dev).unwrap());
    let err = QnxEfs::open(&mut dev).err().unwrap();
    assert!(err.to_string().contains("revision 2"), "{err}");
}

/// Open and read everything; any outcome but a panic or a hang is fine.
fn exercise(bytes: Vec<u8>) {
    let mut dev = MemoryBackend::from_bytes(bytes);
    let _ = qnx_efs::probe(&mut dev);
    let Ok(mut fs) = QnxEfs::open(&mut dev) else {
        return;
    };
    let mut todo = vec![String::from("/")];
    let mut seen = 0;
    while let Some(dir) = todo.pop() {
        let Ok(list) = fs.list(&mut dev, Path::new(&dir)) else {
            continue;
        };
        for e in list {
            seen += 1;
            if seen > 10_000 {
                return;
            }
            let path = format!("{dir}{}/", e.name);
            let p = Path::new(path.trim_end_matches('/'));
            let _ = fs.getattr(&mut dev, p);
            match e.kind {
                EntryKind::Dir => todo.push(path),
                EntryKind::Symlink => {
                    let _ = Filesystem::read_symlink(&mut fs, &mut dev, p);
                }
                EntryKind::Regular => {
                    if let Ok(mut r) = fs.read_file(&mut dev, p) {
                        let _ = r.read_to_end(&mut Vec::new());
                    }
                }
                _ => {}
            }
        }
    }
}

#[test]
fn truncated_images_never_panic() {
    for name in ["le", "be", "qnx"] {
        let img = image(name);
        let len = img.len().min(6 * UNIT);
        let mut cuts: Vec<usize> = (0..len).step_by(4099).collect();
        cuts.extend([1, 15, 16, 17, 40, 64, UNIT - 1, UNIT, UNIT + 1, len - 1]);
        for cut in cuts {
            exercise(img[..cut.min(img.len())].to_vec());
        }
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    for name in ["le", "be"] {
        let img = image(name);
        // Unit texts (unit info, logical record, boot record, entries) and
        // the extent headers at the end of the first two units.
        let spans = [
            0..400,
            UNIT - 1024..UNIT,
            UNIT..UNIT + 48,
            2 * UNIT - 320..2 * UNIT,
        ];
        for span in spans {
            for (n, at) in span.enumerate() {
                let mut bad = img.clone();
                bad[at] ^= [0xff, 0x01, 0x80, 0x04][n % 4];
                exercise(bad);
            }
        }
    }
    // The QNX-written image: every extent header of its busiest unit.
    let mut img = image("qnx");
    let unit = 128 * 1024;
    img.truncate(4 * unit);
    for at in (2 * unit - 127 * 32..2 * unit).step_by(3) {
        let mut bad = img.clone();
        bad[at] ^= 0xff;
        exercise(bad);
    }
}

#[test]
fn chains_that_loop_are_errors() {
    let base = image("le");
    // Entry header 4 of unit 0 (hello.txt): make it its own successor.
    let head = UNIT - 32 * 5;
    let mut img = base.clone();
    img[head + 24..head + 28].copy_from_slice(&[1, 0, 4, 0]);
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = QnxEfs::open(&mut dev).unwrap();
    assert!(fs.list(&mut dev, Path::new("/")).is_err());
    // ... and its own replacement.
    let mut img = base;
    for copy in 0..3 {
        img[head + 4 * copy] &= !0x04;
    }
    img[head + 28..head + 32].copy_from_slice(&[1, 0, 4, 0]);
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = QnxEfs::open(&mut dev).unwrap();
    assert!(fs.list(&mut dev, Path::new("/")).is_err());
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let packed = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/qnx_efs_qnx.img.zst"
    ))
    .unwrap();
    let img =
        fstool::compression::decompress(fstool::compression::Algo::Zstd, &packed, 1 << 30).unwrap();
    let mut dev = fstool::block::MemoryBackend::from_bytes(img);
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::QnxEfs);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "qnx-efs");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
