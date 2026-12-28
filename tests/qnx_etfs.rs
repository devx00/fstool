//! QNX ETFS reader tests.
//!
//! Fixtures (built by `tests/qnx_etfs_mkfixtures.sh`, which records every
//! tool, version and command):
//!
//! * `qnx_etfs_qnx.img.zst`: written by QNX itself (`fs-etfs-ram` with 1 KiB
//!   clusters and 64 KiB blocks; files created, overwritten, renamed, moved
//!   and removed on the mounted filesystem; read back with `etfsctl -S -R`).
//!   It is `tests/qnx_etfs/test_data/test_image.bin` of
//!   NetherlandsForensicInstitute/qnxmount @ 11c8a7f (Apache-2.0),
//!   unmodified. `QNX_TREE` is the listing of the `test_image.tar.gz` QNX's
//!   `tar` wrote next to it (path, type, mode, uid, gid, mtime, size, CRC-32
//!   of the content, link target).
//! * `qnx_etfs_1k.img.zst`, `qnx_etfs_2k.img.zst`: `mketfs` (bigunclemax/mkxfs
//!   @ c39802e, the Linux port of the openqnx `mkxfs`) with 16 KiB blocks
//!   and 1 KiB / 2 KiB clusters. An independent reader (charpy4n6/qnxprobe
//!   @ 8ec9f8a, MIT) extracts the same files from both; the CRC-32 values
//!   it reported for `big.txt` and `rand.bin` are asserted below.
//!
//! No obtainable tool writes raw NAND dumps (pages with their spare area)
//! or images with the records collected behind the data, so those forms are
//! derived here from the mketfs images, following the spare layouts of the
//! Apache-2.0 QNX BSP drivers (`etfs/nand2048`, 2048- and 512-byte pages).
//! Likewise the log-replay cases append hand-made transactions.

#![cfg(all(feature = "qnx-etfs", feature = "zstd"))]

use fstool::block::MemoryBackend;
use fstool::compression::{Algo, decompress};
use fstool::fs::qnx_etfs::{self, Layout, Options, QnxEtfs};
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
    ("copy_of_directory_2", 'd', 0o775, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2", 'd', 0o775, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/another_owner", 'f', 0o664, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/descending", 'f', 0o764, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/executable", 'f', 0o111, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/full_permission", 'f', 0o777, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/read_only", 'f', 0o444, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/root_only", 'f', 0o700, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/standard_file", 'f', 0o664, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("copy_of_directory_2/directory_2/the_weird_one", 'f', 0o2, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_1", 'd', 0o775, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_1/directory_1_1", 'd', 0o775, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_1/directory_1_1/message.txt", 'f', 0o664, 0, 0, 1660884347, 28, 0x04c4113d, ""),
    ("directory_1/link_message.txt", 'l', 0o777, 0, 0, 1660884347, 0, 0x00000000, "directory_1_1/message.txt"),
    ("directory_2", 'd', 0o775, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_2/another_owner", 'f', 0o664, 99, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_2/descending", 'f', 0o764, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_2/executable", 'f', 0o111, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_2/full_permission", 'f', 0o777, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_2/read_only", 'f', 0o444, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_2/root_only", 'f', 0o700, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_2/standard_file", 'f', 0o664, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("directory_2/the_weird_one", 'f', 0o2, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("link_directory_2", 'l', 0o777, 0, 0, 1660884347, 0, 0x00000000, "../directory_2"),
    ("link_link_message.txt", 'l', 0o777, 0, 0, 1660884347, 0, 0x00000000, "directory_1/link_message.txt"),
    ("this_file_is_32_characters_long_", 'f', 0o664, 0, 0, 1660884347, 0, 0x00000000, ""),
    ("this_file_is_a_copy", 'f', 0o664, 0, 0, 1660884347, 16, 0xcece0b0d, ""),
    ("this_file_is_large", 'f', 0o664, 0, 0, 1660884347, 16384, 0x8255247d, ""),
    ("this_file_is_moved", 'f', 0o664, 0, 0, 1660884347, 100, 0x394f5b59, ""),
    ("this_file_is_renamed", 'f', 0o664, 0, 0, 1660884347, 100, 0x53ec2050, ""),
    ("this_file_is_small", 'f', 0o664, 0, 0, 1660884347, 16, 0x8380b6e5, ""),
    ("this_is_a_fifo", 'p', 0o664, 0, 0, 1660884347, 0, 0x00000000, ""),
];

const SPECIAL: [&str; 5] = [
    ".badblks",
    ".counts",
    ".filetable",
    ".lost+found",
    ".reserved",
];
const N32: &str = "exactly-32-characters-long-name1";
const N40: &str = "a-name-that-needs-an-extension-record.txt";

fn n91() -> String {
    format!("{}x", "0123456789".repeat(9))
}

fn image(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(format!("qnx_etfs_{name}.img.zst"));
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    decompress(Algo::Zstd, &raw, 16 << 20).expect("fixture decompresses")
}

fn open(bytes: Vec<u8>) -> (QnxEtfs, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes);
    assert!(qnx_etfs::probe(&mut dev).unwrap());
    (QnxEtfs::open(&mut dev).unwrap(), dev)
}

fn read(fs: &mut QnxEtfs, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.read_file(dev, Path::new(path))
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// Every path below the root with its type.
fn walk(fs: &mut QnxEtfs, dev: &mut MemoryBackend) -> BTreeMap<String, EntryKind> {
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

#[test]
fn qnx_written_image_matches_the_tar_qnx_made_of_it() {
    let (mut fs, mut dev) = open(image("qnx"));
    assert_eq!(fs.layout(), Layout::Transaction);
    assert_eq!(fs.cluster_size(), 1024);
    assert!(!fs.separate_spare());

    // The tar's entries plus the filesystem's own files: the removed file
    // and the old names of the renamed and moved ones are gone.
    let mut tree = walk(&mut fs, &mut dev);
    for name in SPECIAL {
        assert!(tree.remove(name).is_some(), "{name}");
    }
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
        assert_eq!(
            (a.mode, a.uid, a.gid, a.mtime),
            (mode, uid, gid, mtime),
            "{path}"
        );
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
                assert_eq!(a.size, target.len() as u64, "{path}");
            }
            _ => {}
        }
    }
    // The file table is a file like any other: three clusters of entries.
    let table = read(&mut fs, &mut dev, "/.filetable");
    assert_eq!(table.len(), 3072);
    assert_eq!(&table[64 + 32..64 + 43], b".filetable\0");
    assert_eq!(fstool::crc::crc32(&table), 0x807272ea);
    assert_eq!(read(&mut fs, &mut dev, "/.badblks").len(), 1024);
    assert_eq!(read(&mut fs, &mut dev, "/.counts").len(), 40);
    let a = fs.getattr(&mut dev, Path::new("/.lost+found")).unwrap();
    assert_eq!(a.kind, EntryKind::Dir);
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!((st.block_size, st.blocks, st.name_max), (1024, 960, 91));
    assert!(st.blocks_free > 800 && st.blocks_free < 960);
}

fn check_mketfs(mut fs: QnxEtfs, mut dev: MemoryBackend) {
    let mut tree = walk(&mut fs, &mut dev);
    for name in SPECIAL {
        assert!(tree.remove(name).is_some(), "{name}");
    }
    let long = format!("sub/{}", n91());
    let mut want = vec![
        (N40, EntryKind::Regular),
        ("big.txt", EntryKind::Regular),
        ("empty", EntryKind::Dir),
        (N32, EntryKind::Regular),
        ("hello.txt", EntryKind::Regular),
        ("link", EntryKind::Symlink),
        ("rand.bin", EntryKind::Regular),
        ("sub", EntryKind::Dir),
        (long.as_str(), EntryKind::Regular),
        ("sub/deep", EntryKind::Dir),
        ("sub/deep/leaf", EntryKind::Regular),
        ("sub/pipe", EntryKind::Fifo),
        ("zero", EntryKind::Regular),
    ];
    want.sort_by_key(|w| w.0);
    let got: Vec<_> = tree.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    assert_eq!(got, want);

    assert_eq!(read(&mut fs, &mut dev, "/hello.txt"), b"hello efs\n");
    assert_eq!(read(&mut fs, &mut dev, "/zero"), b"");
    // 40000 bytes: several transactions, split at 16 KiB block boundaries.
    let data = read(&mut fs, &mut dev, "/big.txt");
    assert_eq!(data, big());
    assert_eq!(fstool::crc::crc32(&data), 0x3d1a5a11);
    let data = read(&mut fs, &mut dev, "/rand.bin");
    assert_eq!(data, random());
    assert_eq!(fstool::crc::crc32(&data), 0x979b0cb9);
    assert_eq!(read(&mut fs, &mut dev, "/sub/deep/leaf"), b"nested\n");
    // Names of 32 bytes (no terminator in the short field), 41 and the
    // 91-byte maximum (short field plus a full extension record).
    assert_eq!(read(&mut fs, &mut dev, &format!("/{N32}")), b"n32\n");
    assert_eq!(read(&mut fs, &mut dev, &format!("/{N40}")), b"n40\n");
    assert_eq!(read(&mut fs, &mut dev, &format!("/{long}")), b"n91\n");
    assert_eq!(
        Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/link")).unwrap(),
        Path::new("sub/deep/leaf")
    );
    assert!(fs.list(&mut dev, Path::new("/empty")).unwrap().is_empty());
    assert!(
        fs.list(&mut dev, Path::new("/.lost+found"))
            .unwrap()
            .is_empty()
    );

    let a = fs.getattr(&mut dev, Path::new("/zero")).unwrap();
    assert_eq!(
        (a.mode, a.uid, a.gid, a.size, a.nlink),
        (0o600, 1000, 100, 0, 1)
    );
    assert_eq!(
        (a.atime, a.mtime, a.ctime),
        (1_700_000_000, 1_700_000_000, 1_700_000_000)
    );
    assert_eq!(a.inode, 7);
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
    // Root: itself, its parent link, `.lost+found`, `empty` and `sub`.
    let a = fs.getattr(&mut dev, Path::new("/")).unwrap();
    assert_eq!((a.kind, a.nlink, a.inode), (EntryKind::Dir, 5, 0));
    let root = fs.list(&mut dev, Path::new("/")).unwrap();
    let e = root.iter().find(|e| e.name == "big.txt").unwrap();
    assert_eq!((e.size, e.inode), (40000, 8));

    // Seeks across cluster and block boundaries.
    let want = big();
    let mut r = fs.open_file_ro(&mut dev, Path::new("/big.txt")).unwrap();
    assert_eq!(r.len(), 40000);
    for &(pos, len) in &[
        (0usize, 1usize),
        (1023, 2),
        (16000, 1000),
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
fn mketfs_1k_clusters() {
    let (mut fs, mut dev) = open(image("1k"));
    assert_eq!(
        (fs.layout(), fs.cluster_size()),
        (Layout::Transaction, 1024)
    );
    let st = fs.statfs(&mut dev).unwrap();
    // 8 blocks of 16 clusters, 51 of them written.
    assert_eq!((st.blocks, st.blocks_free), (128, 77));
    check_mketfs(fs, dev);
}

#[test]
fn mketfs_2k_clusters() {
    let (fs, dev) = open(image("2k"));
    assert_eq!(
        (fs.layout(), fs.cluster_size()),
        (Layout::Transaction, 2048)
    );
    check_mketfs(fs, dev);
}

/// Split a transaction-form image into `(cluster data, record)` pairs.
fn records(img: &[u8], cluster: usize) -> Vec<(&[u8], &[u8])> {
    img.chunks_exact(cluster + 16)
        .map(|c| c.split_at(cluster))
        .collect()
}

fn crc16_arc(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// The 64-byte spare area a 2048-byte-page driver writes for `trans`.
fn spare_2048(data: &[u8], trans: &[u8]) -> [u8; 64] {
    let mut s = [0xff; 64];
    if trans.iter().all(|&b| b == 0xff) {
        return s;
    }
    s[46] = trans[8];
    s[47] = trans[6];
    s[48..52].copy_from_slice(&trans[12..16]);
    s[52..54].copy_from_slice(&trans[0..2]);
    s[54..56].copy_from_slice(&trans[4..6]);
    s[56..60].copy_from_slice(&fstool::crc::crc32(data).to_le_bytes());
    let crc = fstool::crc::crc32(&s[..60]);
    s[60..64].copy_from_slice(&crc.to_le_bytes());
    s
}

/// The two 16-byte spare areas of a 512-byte-page cluster.
fn spare_512(data: &[u8], trans: &[u8]) -> [[u8; 16]; 2] {
    let (mut a, mut b) = ([0xff; 16], [0xff; 16]);
    if trans.iter().all(|&b| b == 0xff) {
        return [a, b];
    }
    let crc = fstool::crc::crc32(data).to_le_bytes();
    a[0..4].copy_from_slice(&trans[12..16]);
    a[4] = trans[6];
    a[6..8].copy_from_slice(&trans[0..2]);
    a[8..10].copy_from_slice(&trans[4..6]);
    a[10..12].copy_from_slice(&crc[0..2]);
    a[12] = trans[8];
    a[13] = 0;
    let sum = crc16_arc(&a[..14]);
    a[14..16].copy_from_slice(&sum.to_le_bytes());
    b[0..2].copy_from_slice(&crc[2..4]);
    [a, b]
}

fn nand_2048(img: &[u8], separate: bool) -> Vec<u8> {
    let (mut data, mut spare) = (Vec::new(), Vec::new());
    for (d, t) in records(img, 2048) {
        data.extend_from_slice(d);
        let s = spare_2048(d, t);
        if separate {
            spare.extend_from_slice(&s);
        } else {
            data.extend_from_slice(&s);
        }
    }
    data.extend(spare);
    data
}

fn nand_512(img: &[u8], separate: bool) -> Vec<u8> {
    let (mut data, mut spare) = (Vec::new(), Vec::new());
    for (d, t) in records(img, 1024) {
        let [a, b] = spare_512(d, t);
        if separate {
            data.extend_from_slice(d);
            spare.extend_from_slice(&a);
            spare.extend_from_slice(&b);
        } else {
            data.extend_from_slice(&d[..512]);
            data.extend_from_slice(&a);
            data.extend_from_slice(&d[512..]);
            data.extend_from_slice(&b);
        }
    }
    data.extend(spare);
    data
}

fn separate_records(img: &[u8], cluster: usize) -> Vec<u8> {
    let recs = records(img, cluster);
    let mut out: Vec<u8> = recs.iter().flat_map(|r| r.0.iter().copied()).collect();
    out.extend(recs.iter().flat_map(|r| r.1.iter().copied()));
    out
}

#[test]
fn raw_nand_2048_dumps_are_detected() {
    for separate in [false, true] {
        let (fs, dev) = open(nand_2048(&image("2k"), separate));
        assert_eq!((fs.layout(), fs.cluster_size()), (Layout::Nand2048, 2048));
        assert_eq!(fs.separate_spare(), separate);
        check_mketfs(fs, dev);
    }
}

#[test]
fn raw_nand_512_dumps_are_detected() {
    for separate in [false, true] {
        let (fs, dev) = open(nand_512(&image("1k"), separate));
        assert_eq!((fs.layout(), fs.cluster_size()), (Layout::Nand512, 1024));
        assert_eq!(fs.separate_spare(), separate);
        check_mketfs(fs, dev);
    }
}

#[test]
fn records_behind_the_data_are_detected() {
    for (name, cluster) in [("1k", 1024), ("2k", 2048)] {
        let (fs, dev) = open(separate_records(&image(name), cluster));
        assert_eq!(fs.layout(), Layout::Transaction);
        assert_eq!(fs.cluster_size(), cluster as u32);
        assert!(fs.separate_spare());
        check_mketfs(fs, dev);
    }
}

#[test]
fn geometry_can_be_given() {
    // A dump with trailing bytes no longer divides evenly; the geometry
    // has to be named.
    let mut img = image("1k");
    img.extend_from_slice(&[0xff; 100]);
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(!qnx_etfs::probe(&mut dev).unwrap());
    assert!(QnxEtfs::open(&mut dev).is_err());
    let options = Options {
        layout: Some(Layout::Transaction),
        cluster_size: Some(1024),
        separate_spare: Some(false),
    };
    let fs = QnxEtfs::open_with(&mut dev, options).unwrap();
    check_mketfs(fs, dev);

    // The wrong geometry finds no file table.
    let mut dev = MemoryBackend::from_bytes(image("1k"));
    for options in [
        Options {
            cluster_size: Some(2048),
            ..Options::default()
        },
        Options {
            layout: Some(Layout::Nand2048),
            ..Options::default()
        },
        Options {
            separate_spare: Some(true),
            ..Options::default()
        },
    ] {
        assert!(QnxEtfs::open_with(&mut dev, options).is_err());
    }
    let bad = Options {
        cluster_size: Some(1000),
        ..Options::default()
    };
    assert!(QnxEtfs::open_with(&mut dev, bad).is_err());
}

#[test]
fn spare_records_with_a_bad_checksum_are_dropped() {
    // hello.txt is the third cluster of the image. With its record's
    // checksum broken the cluster is not part of the file any more.
    let mut img = nand_2048(&image("2k"), false);
    let recs = image("2k");
    let recs = records(&recs, 2048);
    let at = recs
        .iter()
        .position(|r| r.1[0] == 6 && r.1[..8] == [6, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    img[at * 2112 + 2048 + 60] ^= 0x10;
    let (mut fs, mut dev) = open(img);
    assert_eq!(read(&mut fs, &mut dev, "/hello.txt"), [0; 10]);
    assert_eq!(read(&mut fs, &mut dev, "/big.txt"), big());

    // A dump whose records carry a checksum the reader does not know is
    // still read: the field is then ignored.
    let mut img = nand_2048(&image("2k"), false);
    for chunk in img.chunks_exact_mut(2112) {
        if chunk[2048 + 40..].iter().any(|&b| b != 0xff) {
            chunk[2048 + 60] ^= 0x55;
        }
    }
    let (fs, dev) = open(img);
    check_mketfs(fs, dev);
}

/// Overwrite the erased cluster at medium position `index`.
fn put(img: &mut [u8], index: usize, fid: u32, cluster: u32, n: u16, seq: u32, data: &[u8]) {
    let at = index * 1040;
    assert!(img[at..at + 1040].iter().all(|&b| b == 0xff), "slot in use");
    img[at..at + data.len()].copy_from_slice(data);
    let t = &mut img[at + 1024..at + 1040];
    t[0..4].copy_from_slice(&fid.to_le_bytes());
    t[4..8].copy_from_slice(&cluster.to_le_bytes());
    t[8..10].copy_from_slice(&n.to_le_bytes());
    t[10] = 0;
    t[11] = 0;
    t[12..16].copy_from_slice(&seq.to_le_bytes());
}

fn hello(img: Vec<u8>) -> Vec<u8> {
    let (mut fs, mut dev) = open(img);
    assert_eq!(read(&mut fs, &mut dev, "/big.txt"), big());
    read(&mut fs, &mut dev, "/hello.txt")
}

#[test]
fn the_newest_transaction_wins() {
    let base = image("1k");
    // hello.txt is fid 6; its block has sequence 0.
    let mut img = base.clone();
    put(&mut img, 100, 6, 0, 1, 100, b"HELLO ETFS");
    assert_eq!(hello(img), b"HELLO ETFS");
    // Equal sequence: the later position on the medium is newer.
    let mut img = base.clone();
    put(&mut img, 100, 6, 0, 1, 0, b"same block");
    assert_eq!(hello(img), b"same block");
    // An older sequence loses wherever it sits: big.txt (fid 8) ends in a
    // block with sequence 3.
    let mut img = base.clone();
    put(&mut img, 100, 8, 39, 1, 0, &[b'x'; 1024]);
    assert_eq!(hello(img), b"hello efs\n");
    // Sequence order, not position, decides between two rewrites.
    let mut img = base.clone();
    put(&mut img, 100, 6, 0, 1, 200, b"newest....");
    put(&mut img, 110, 6, 0, 1, 150, b"older.....");
    assert_eq!(hello(img), b"newest....");
}

#[test]
fn interrupted_transactions_are_discarded() {
    let base = image("1k");
    // Two clusters announced, one written.
    let mut img = base.clone();
    put(&mut img, 100, 6, 0, 2, 100, b"HELLO ETFS");
    assert_eq!(hello(img.clone()), b"hello efs\n");
    // Completed, it takes effect.
    put(&mut img, 101, 6, 1, 1, 100, b"");
    assert_eq!(hello(img), b"HELLO ETFS");
    // A record the driver flagged as a data error is not replayed.
    let mut img = base.clone();
    put(&mut img, 100, 6, 0, 1, 100, b"HELLO ETFS");
    img[100 * 1040 + 1024 + 10] = 5;
    assert_eq!(hello(img), b"hello efs\n");
    let mut img = base;
    put(&mut img, 100, 6, 0, 1, 100, b"HELLO ETFS");
    img[100 * 1040 + 1024 + 11] = 5;
    assert_eq!(hello(img), b"hello efs\n");
}

#[test]
fn file_table_entries_without_a_parent_are_not_listed() {
    // Entry 6 (hello.txt) of the table in cluster 0: pfid = 0xffff, as the
    // driver leaves a removed file.
    let mut img = image("1k");
    img[6 * 64 + 2..6 * 64 + 4].fill(0xff);
    let (mut fs, mut dev) = open(img);
    assert!(fs.getattr(&mut dev, Path::new("/hello.txt")).is_err());
    assert_eq!(read(&mut fs, &mut dev, "/big.txt"), big());
    // A newer file table replaces the old one cluster by cluster.
    let base = image("1k");
    let mut table = base[..1024].to_vec();
    table[6 * 64 + 32..6 * 64 + 37].copy_from_slice(b"HELLO");
    let mut img = base;
    put(&mut img, 100, 1, 0, 1, 100, &table);
    let (mut fs, mut dev) = open(img);
    assert!(fs.getattr(&mut dev, Path::new("/hello.txt")).is_err());
    assert_eq!(read(&mut fs, &mut dev, "/HELLO.txt"), b"hello efs\n");
    // Holes read as zeros: grow zero's size past any cluster it owns.
    let mut img = image("1k");
    img[7 * 64 + 28..7 * 64 + 32].copy_from_slice(&3000u32.to_le_bytes());
    let (mut fs, mut dev) = open(img);
    assert_eq!(read(&mut fs, &mut dev, "/zero"), vec![0; 3000]);
}

#[test]
fn probe_rejects_foreign_data() {
    for bytes in [
        Vec::new(),
        vec![0u8; 8],
        vec![0u8; 1040 * 64],
        vec![0xffu8; 1040 * 64],
        vec![0u8; 1 << 16],
        (0..1040 * 64).map(|i| (i * 31 % 251) as u8).collect(),
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!qnx_etfs::probe(&mut dev).unwrap());
        assert!(QnxEtfs::open(&mut dev).is_err());
    }
    // Live records, but no file table among them.
    let mut img = image("1k");
    img[64 + 32..64 + 42].copy_from_slice(b".filetabel");
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(!qnx_etfs::probe(&mut dev).unwrap());
}

/// Open and read everything; any outcome but a panic or a hang is fine.
fn exercise(bytes: Vec<u8>, options: Options) {
    let mut dev = MemoryBackend::from_bytes(bytes);
    let _ = qnx_etfs::probe(&mut dev);
    let Ok(mut fs) = QnxEtfs::open_with(&mut dev, options) else {
        return;
    };
    let mut todo = vec![String::from("/")];
    while let Some(dir) = todo.pop() {
        let Ok(list) = fs.list(&mut dev, Path::new(&dir)) else {
            continue;
        };
        for e in list {
            let path = format!("{dir}{}/", e.name);
            let p = Path::new(path.trim_end_matches('/'));
            let _ = fs.getattr(&mut dev, p);
            match e.kind {
                EntryKind::Dir => todo.push(path),
                EntryKind::Symlink => {
                    let _ = Filesystem::read_symlink(&mut fs, &mut dev, p);
                }
                EntryKind::Regular => {
                    if let Ok(r) = fs.read_file(&mut dev, p) {
                        // A corrupted size may claim gigabytes of zeros.
                        let _ = r.take(1 << 20).read_to_end(&mut Vec::new());
                    }
                }
                _ => {}
            }
        }
    }
}

#[test]
fn truncated_images_never_panic() {
    let given = Options {
        layout: Some(Layout::Transaction),
        cluster_size: Some(1024),
        separate_spare: Some(false),
    };
    for name in ["1k", "2k", "qnx"] {
        let img = image(name);
        let len = img.len().min(200_000);
        let mut cuts: Vec<usize> = (0..len).step_by(1039).collect();
        cuts.extend([1, 15, 16, 127, 128, 1024, 1039, 1040, 1041, 2080, len - 1]);
        for cut in cuts {
            exercise(img[..cut].to_vec(), Options::default());
            exercise(img[..cut].to_vec(), given);
        }
    }
    let raw = nand_512(&image("1k"), false);
    for cut in (0..raw.len()).step_by(4099) {
        let nand = Options {
            layout: Some(Layout::Nand512),
            ..Options::default()
        };
        exercise(raw[..cut].to_vec(), nand);
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    let given = Options {
        layout: Some(Layout::Transaction),
        cluster_size: Some(1024),
        separate_spare: Some(false),
    };
    let img = image("1k");
    // The file table (two clusters) and the records of the first clusters.
    let mut spots: Vec<usize> = (0..1024).chain(1040..1040 + 1024).collect();
    for index in 0..56 {
        spots.extend(index * 1040 + 1024..index * 1040 + 1040);
    }
    for (n, at) in spots.into_iter().enumerate() {
        let mut bad = img.clone();
        bad[at] ^= [0xff, 0x01, 0x80, 0x40][n % 4];
        exercise(bad.clone(), Options::default());
        exercise(bad, given);
    }
    // Raw spare areas.
    let raw = nand_2048(&image("2k"), false);
    for index in 0..30 {
        for at in 40..64 {
            let mut bad = raw.clone();
            bad[index * 2112 + 2048 + at] ^= 0xff;
            exercise(bad, Options::default());
        }
    }
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let packed = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/qnx_etfs_qnx.img.zst"
    ))
    .unwrap();
    let img =
        fstool::compression::decompress(fstool::compression::Algo::Zstd, &packed, 1 << 30).unwrap();
    let mut dev = fstool::block::MemoryBackend::from_bytes(img);
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::QnxEtfs);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "qnx-etfs");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
