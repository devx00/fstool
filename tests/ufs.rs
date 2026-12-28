//! UFS1/UFS2 reader tests.
//!
//! `ufs_v{1,2}_{le,be}.img`, `ufs_v1_8k.img` and `ufs_big_*.img.zst` were
//! written by makefs 20190105-3+b1 (Debian trixie package `makefs`, the
//! MirBSD/NetBSD makefs) in `docker run --rm debian:trixie-slim`, as root,
//! by `tests/ufs_mkfixtures.sh`:
//!
//! ```sh
//! makefs -t ffs -B le|be -o version=1|2,bsize=4096,fsize=512,density=1024 \
//!     -s 224k ufs_v<N>_<E>.img tree
//! makefs -t ffs -B le -o version=1,bsize=8192,fsize=1024,density=2048 \
//!     -s 288k ufs_v1_8k.img tree
//! makefs -t ffs -B le|be -o version=1|2,bsize=4096,fsize=512 big.img big
//! zstd -19 big.img
//! ```
//!
//! The big images hold one 4.5 MB file reaching the double indirect block.
//!
//! `ufs_fbsd_{ufs1,ufs2,dirty}.img.zst` were written by the kernel and
//! `newfs` of FreeBSD 14.5-RELEASE (arm64 VM image under QEMU 11.1.3, see
//! `tests/ufs_mkfixtures_freebsd.sh`): `newfs -O1 -b 4096 -f 512` with four
//! cylinder groups; `newfs -O2 -U -j` (soft-updates journal) with
//! `setextattr` attributes, a `mksnap_ffs` snapshot and nanosecond and
//! birth times; and the same left mounted when the VM was killed. Each
//! holds a sparse file with data behind the direct, single, double and
//! triple indirect pointers. The expected values are the guest's `stat`
//! and `df` output.
//!
//! Everything packed with zstd needs the `zstd` feature
//! (`--features ufs,zstd`); the tests on the plain images run without.
//!
//! No obtainable tool writes the SunOS/Solaris, 4.2BSD or NeXTstep
//! dialects into images this small, so those are derived here from the
//! makefs ones by rewriting exactly the fields in which the dialects
//! differ (see `convert`). The derived images were cross-checked against
//! the Linux 6.8 `ufs` driver (`mount -o ro,ufstype=sun|sunx86|old|sunos|
//! hp`), which listed the same names, sizes, owners, device numbers and
//! file checksums.

#![cfg(feature = "ufs")]

use fstool::block::MemoryBackend;
use fstool::fs::ufs::{self, Flavour, Options, Ufs};
use fstool::fs::{EntryKind, Filesystem};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const V1_LE: &[u8] = include_bytes!("ufs_v1_le.img");
const V1_BE: &[u8] = include_bytes!("ufs_v1_be.img");
const V2_LE: &[u8] = include_bytes!("ufs_v2_le.img");
const V2_BE: &[u8] = include_bytes!("ufs_v2_be.img");
const V1_8K: &[u8] = include_bytes!("ufs_v1_8k.img");

/// `(name, image, version, big-endian)`.
const SMALL: [(&str, &[u8], u8, bool); 5] = [
    ("v1_le", V1_LE, 1, false),
    ("v1_be", V1_BE, 1, true),
    ("v2_le", V2_LE, 2, false),
    ("v2_be", V2_BE, 2, true),
    ("v1_8k", V1_8K, 1, false),
];

/// Byte offset of the superblock in every fixture.
const SB: usize = 8192;

fn open(bytes: &[u8]) -> (Ufs, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
    assert!(ufs::probe(&mut dev).unwrap());
    (Ufs::open(&mut dev).unwrap(), dev)
}

fn names(fs: &Ufs, dev: &mut MemoryBackend, path: &str) -> Vec<String> {
    let mut names: Vec<_> = fs
        .list_path(dev, path)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    names
}

fn contents(fs: &Ufs, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// `n` lines of seven digits, as the generator's `awk` writes them.
fn lines(n: u32) -> Vec<u8> {
    (0..n)
        .flat_map(|i| format!("{i:07}\n").into_bytes())
        .collect()
}

fn long_name() -> String {
    "L".repeat(255)
}

fn many_name(i: u32) -> String {
    format!("file-with-a-rather-long-name-to-fill-blocks-{i:03}")
}

/// Check the whole tree of a small image; `ids` maps the stored owner of
/// `wide` (100000:200000) to what the dialect can represent.
fn check_tree(fs: &mut Ufs, dev: &mut MemoryBackend, tag: &str, wide: (u32, u32)) {
    let long = long_name();
    let mut root = vec![
        long.as_str(),
        "dev",
        "dir",
        "empty",
        "emptydir",
        "frag.bin",
        "hard1",
        "hard2",
        "hello.txt",
        "indirect.bin",
        "long-link",
        "many",
        "owned",
        "short-link",
        "sym119",
        "sym120",
        "sym59",
        "sym60",
        "tiny",
        "wide",
    ];
    root.sort();
    assert_eq!(names(fs, dev, "/"), root, "{tag}");
    assert_eq!(names(fs, dev, ""), root, "{tag}");
    assert_eq!(names(fs, dev, "emptydir"), [] as [&str; 0], "{tag}");
    assert_eq!(names(fs, dev, "/dir"), ["hard3", "sub"], "{tag}");
    assert_eq!(names(fs, dev, "dir/sub/deep"), ["leaf.txt"], "{tag}");
    assert_eq!(names(fs, dev, "dev"), ["big", "fifo", "null", "sda"]);
    // A directory spanning several blocks.
    let many: Vec<_> = (0..100).map(many_name).collect();
    assert_eq!(names(fs, dev, "many"), many, "{tag}");
    for i in [0, 37, 99] {
        let path = format!("many/{}", many_name(i));
        assert_eq!(contents(fs, dev, &path), format!("{i}\n").into_bytes());
    }

    assert_eq!(contents(fs, dev, "/hello.txt"), b"hello ufs\n", "{tag}");
    assert_eq!(contents(fs, dev, "empty"), b"");
    assert_eq!(contents(fs, dev, "tiny"), b"x");
    assert_eq!(contents(fs, dev, &long), b"long name\n");
    assert_eq!(contents(fs, dev, "dir/sub/deep/leaf.txt"), b"deep file\n");
    // A full block followed by tail fragments.
    assert_eq!(contents(fs, dev, "frag.bin"), lines(625), "{tag}");
    // Twelve direct blocks and the start of the single indirect block.
    assert_eq!(contents(fs, dev, "indirect.bin"), lines(6400), "{tag}");
    // `..` follows the stored entries.
    assert_eq!(
        contents(fs, dev, "dir/sub/deep/../../../dir/./sub/../../hello.txt"),
        b"hello ufs\n"
    );

    for (link, target) in [
        ("short-link", "hello.txt".to_string()),
        ("sym59", "a".repeat(59)),
        ("sym60", "b".repeat(60)),
        ("sym119", "c".repeat(119)),
        ("sym120", "d".repeat(120)),
        ("long-link", format!("/long/{}", "e".repeat(394))),
    ] {
        let got = Ufs::read_symlink(fs, dev, link).unwrap();
        assert_eq!(got, target, "{tag} {link}");
        let a = fs.getattr(dev, Path::new(link)).unwrap();
        assert_eq!(
            (a.kind, a.mode, a.size),
            (EntryKind::Symlink, 0o777, target.len() as u64)
        );
    }
    assert!(Ufs::read_symlink(fs, dev, "hello.txt").is_err());
    assert!(fs.open_file_reader(dev, "short-link").is_err());
    assert!(fs.open_file_reader(dev, "dir").is_err());
    assert!(fs.open_file_reader(dev, "nope").is_err());
    assert!(fs.list_path(dev, "hello.txt").is_err());
    assert!(fs.list_path(dev, "hello.txt/x").is_err());

    let mut attr = |p: &str| fs.getattr(dev, Path::new(p)).unwrap();
    let f = attr("hello.txt");
    assert_eq!(
        (f.kind, f.mode, f.uid, f.gid, f.size, f.nlink),
        (EntryKind::Regular, 0o644, 0, 0, 10, 1),
        "{tag}"
    );
    assert_eq!(f.mtime, 981_173_106, "{tag}");
    assert_eq!(attr("short-link").mtime, 1_286_705_410);
    let o = attr("owned");
    assert_eq!((o.mode, o.uid, o.gid, o.size), (0o4750, 1000, 2000, 6));
    let w = attr("wide");
    assert_eq!((w.mode, w.uid, w.gid), (0o600, wide.0, wide.1), "{tag}");
    let d = attr("emptydir");
    assert_eq!((d.kind, d.mode, d.nlink), (EntryKind::Dir, 0o1777, 2));
    assert_eq!(attr("dir").nlink, 3);
    assert_eq!(attr("/").kind, EntryKind::Dir);
    assert_eq!(attr("/").inode, 2);
    // Hard links share one inode.
    let (h1, h2, h3) = (attr("hard1"), attr("hard2"), attr("dir/hard3"));
    assert_eq!((h1.nlink, h1.size), (3, 7));
    assert!(h1.inode == h2.inode && h2.inode == h3.inode && h1.inode > 2);
    // Devices: makefs stores the Linux `st_rdev` it was given.
    for (path, kind, rdev) in [
        ("dev/null", EntryKind::Char, 0x103),
        ("dev/sda", EntryKind::Block, 0x800),
        ("dev/big", EntryKind::Char, 0x20_c801),
        ("dev/fifo", EntryKind::Fifo, 0),
    ] {
        let a = attr(path);
        assert_eq!((a.kind, a.rdev, a.size), (kind, rdev, 0), "{tag} {path}");
    }
    assert_eq!(attr("hello.txt").rdev, 0);
    assert_eq!(contents(fs, dev, "hard2"), b"linked\n");
    assert_eq!(contents(fs, dev, "dir/hard3"), b"linked\n");

    let listed = fs.list_path(dev, "/").unwrap();
    let entry = |n: &str| listed.iter().find(|e| e.name == n).unwrap();
    assert_eq!(entry("dir").kind, EntryKind::Dir);
    assert_eq!(entry("sym60").kind, EntryKind::Symlink);
    assert_eq!(
        (entry("indirect.bin").kind, entry("indirect.bin").size),
        (EntryKind::Regular, 51_200)
    );
    assert_eq!(entry("hard1").inode, entry("hard2").inode);
    assert_eq!(entry("dir").size, 0);
}

#[test]
fn superblock_and_statfs() {
    for (tag, img, version, be) in SMALL {
        let (mut fs, mut dev) = open(img);
        assert_eq!(fs.version(), version, "{tag}");
        assert_eq!(fs.is_big_endian(), be, "{tag}");
        assert_eq!(fs.flavour(), Flavour::Bsd44, "{tag}");
        assert_eq!(fs.superblock_offset(), 8192);
        assert!(fs.is_clean());
        let (bsize, fsize) = if tag == "v1_8k" {
            (8192, 1024)
        } else {
            (4096, 512)
        };
        assert_eq!((fs.block_size(), fs.fragment_size()), (bsize, fsize));
        let st = fs.statfs(&mut dev).unwrap();
        assert_eq!(st.block_size, fsize);
        assert_eq!(st.name_max, 255);
        // 127 files and directories.
        assert_eq!(st.inodes - st.inodes_free, 127, "{tag}");
        assert!(st.blocks_avail < st.blocks_free && st.blocks_free < st.blocks);
        assert!(st.blocks * u64::from(fsize) <= img.len() as u64);
    }
    let (mut fs, mut dev) = open(V1_LE);
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(
        (st.blocks, st.blocks_free, st.blocks_avail, st.inodes),
        (335, 83, 67, 222)
    );
}

#[test]
fn trees_match_the_source() {
    for (tag, img, _, _) in SMALL {
        let (mut fs, mut dev) = open(img);
        check_tree(&mut fs, &mut dev, tag, (100_000, 200_000));
    }
}

#[test]
fn inode_details() {
    for (tag, img, version, _) in SMALL {
        let (fs, mut dev) = open(img);
        let i = fs.inode_info(&mut dev, "hello.txt").unwrap();
        assert_eq!(i.mode, 0o100644, "{tag}");
        assert_eq!((i.mtime.sec, i.mtime.nsec), (981_173_106, 0));
        assert_eq!(i.size, 10);
        assert_eq!(i.birthtime.is_some(), version == 2, "{tag}");
        assert_eq!(i.ext_size, 0);
        let frag = fs.inode_info(&mut dev, "frag.bin").unwrap();
        let sectors = u64::from(fs.fragment_size()) / 512;
        // 5000 bytes round up to whole fragments, not to a whole block.
        assert_eq!(
            frag.blocks,
            5000u64.div_ceil(u64::from(fs.fragment_size())) * sectors,
            "{tag}"
        );
        let null = fs.inode_info(&mut dev, "dev/null").unwrap();
        assert_eq!((null.mode, null.rdev_raw), (0o020644, 0x103));
        // Symlinks under the inline limit occupy no blocks.
        let limit = if version == 2 { 120 } else { 60 };
        for (link, len) in [
            ("sym59", 59),
            ("sym60", 60),
            ("sym119", 119),
            ("sym120", 120),
        ] {
            let s = fs.inode_info(&mut dev, link).unwrap();
            assert_eq!(s.blocks == 0, len < limit, "{tag} {link}");
        }
    }
}

#[test]
fn directory_record_types() {
    for (tag, img, _, _) in SMALL {
        let (fs, mut dev) = open(img);
        let raw = fs.raw_entries(&mut dev, "/").unwrap();
        let ty = |n: &str| raw.iter().find(|e| e.0 == n).unwrap().2;
        assert_eq!(
            (ty("."), ty(".."), ty("hello.txt"), ty("dir"), ty("sym60")),
            (4, 4, 8, 4, 10),
            "{tag}"
        );
        assert_eq!(raw.iter().find(|e| e.0 == ".").unwrap().1, 2);
        let raw = fs.raw_entries(&mut dev, "dev").unwrap();
        let ty = |n: &str| raw.iter().find(|e| e.0 == n).unwrap().2;
        assert_eq!((ty("null"), ty("sda"), ty("fifo")), (2, 6, 1), "{tag}");
    }
}

#[test]
fn seeking() {
    for (tag, img, _, _) in SMALL {
        let (mut fs, mut dev) = open(img);
        let want = lines(6400);
        let mut r = fs
            .open_file_ro(&mut dev, Path::new("/indirect.bin"))
            .unwrap();
        assert_eq!(r.len(), 51_200, "{tag}");
        let mut buf = [0; 24];
        // Across the last direct block into the indirect one.
        for pos in [0usize, 4090, 49_140, 49_152, 51_176] {
            r.seek(SeekFrom::Start(pos as u64)).unwrap();
            r.read_exact(&mut buf).unwrap();
            assert_eq!(buf, want[pos..pos + 24], "{tag} {pos}");
        }
        r.seek(SeekFrom::End(-8)).unwrap();
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, b"0006399\n");
        r.seek(SeekFrom::Current(1000)).unwrap();
        assert_eq!(r.read(&mut buf).unwrap(), 0);
        assert!(r.seek(SeekFrom::End(-51_201)).is_err());
    }
}

#[test]
fn trailing_data_and_probe() {
    let mut img = V2_BE.to_vec();
    img.extend(std::iter::repeat_n(0xa5, 70_000));
    let (mut fs, mut dev) = open(&img);
    check_tree(&mut fs, &mut dev, "padded", (100_000, 200_000));

    for bytes in [vec![], vec![0; 7], vec![0; 9567], vec![0; 300_000]] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!ufs::probe(&mut dev).unwrap());
        assert!(Ufs::open(&mut dev).is_err());
    }
    // The magic alone, without a plausible geometry, is not enough.
    let mut img = vec![0; 300_000];
    img[SB + 1372..SB + 1376].copy_from_slice(&0x0001_1954u32.to_le_bytes());
    assert!(!ufs::probe(&mut MemoryBackend::from_bytes(img)).unwrap());
}

// ---------------------------------------------------------------------
// Superblock locations
// ---------------------------------------------------------------------

fn rd32(img: &[u8], off: usize, be: bool) -> u32 {
    let b = img[off..off + 4].try_into().unwrap();
    if be {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

fn wr16(img: &mut [u8], off: usize, be: bool, v: u16) {
    let b = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    img[off..off + 2].copy_from_slice(&b);
}

fn wr32(img: &mut [u8], off: usize, be: bool, v: u32) {
    let b = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    img[off..off + 4].copy_from_slice(&b);
}

fn wr64(img: &mut [u8], off: usize, be: bool, v: u64) {
    let b = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    img[off..off + 8].copy_from_slice(&b);
}

#[test]
fn superblock_search_order() {
    // The copies below overwrite whatever the image keeps at 64 KiB, so
    // those cases check a file that lives elsewhere, not the whole tree.
    // A stale UFS1 superblock copy at 64 KiB (where a backup may sit) must
    // not win over the primary at 8 KiB, even with a different geometry.
    let mut img = V1_LE.to_vec();
    let sb = img[SB..SB + 1376].to_vec();
    img[65536..65536 + 1376].copy_from_slice(&sb);
    wr32(&mut img, 65536 + 184, false, 1); // one inode per group
    let (fs, mut dev) = open(&img);
    assert_eq!(fs.superblock_offset(), 8192);
    assert_eq!(contents(&fs, &mut dev, "hello.txt"), b"hello ufs\n");
    assert_eq!(names(&fs, &mut dev, "dir"), ["hard3", "sub"]);

    // With the primary destroyed, a copy elsewhere still opens the image.
    let mut img = V1_LE.to_vec();
    img[65536..65536 + 1376].copy_from_slice(&sb);
    img[SB..SB + 1376].fill(0);
    let (fs, mut dev) = open(&img);
    assert_eq!(fs.superblock_offset(), 65536);
    assert_eq!(contents(&fs, &mut dev, "hello.txt"), b"hello ufs\n");

    // UFS2 superblocks name their own location: one found elsewhere is a
    // backup and loses to the copy that sits where it says.
    let mut img = V2_LE.to_vec();
    let sb = img[SB..SB + 1376].to_vec();
    img[65536..65536 + 1376].copy_from_slice(&sb);
    wr32(&mut img, 65536 + 184, false, 1);
    assert_eq!(open(&img).0.superblock_offset(), 8192);
    // Moved to the piggyback and floppy locations (makefs leaves the
    // first 8 KiB to the boot blocks; 256 KiB is past the image).
    for off in [262_144usize, 0] {
        let mut img = V2_LE.to_vec();
        img.resize(300_000, 0);
        img[SB..SB + 1376].fill(0);
        img[off..off + 1376].copy_from_slice(&sb);
        wr64(&mut img, off + 1000, false, off as u64);
        let (mut fs, mut dev) = open(&img);
        assert_eq!(fs.superblock_offset(), off as u64);
        check_tree(&mut fs, &mut dev, "moved", (100_000, 200_000));
    }
}

// ---------------------------------------------------------------------
// Dialects
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Dialect {
    /// 4.2BSD/4.3BSD, NeXTstep: 16-bit ids, 16-bit name lengths.
    Old,
    /// Solaris on SPARC: state word at 1336.
    Sun,
    /// Solaris on x86: state word in place of `fs_npsect`.
    SunX86,
}

/// Rewrite a makefs UFS1 image (one cylinder group, direct directory
/// blocks only) into another dialect, touching only what differs:
/// the superblock's format markers, the place of the owner ids, the
/// device number slot and the directory record header.
fn convert(src: &[u8], be: bool, dialect: Dialect) -> Vec<u8> {
    let mut img = src.to_vec();
    assert_eq!(rd32(&img, SB + 1372, be), 0x0001_1954);
    assert_eq!(rd32(&img, SB + 44, be), 1, "one cylinder group");
    let bsize = rd32(&img, SB + 48, be) as usize;
    let fsize = rd32(&img, SB + 52, be) as usize;
    let table = rd32(&img, SB + 16, be) as usize * fsize;
    let ipg = rd32(&img, SB + 184, be) as usize;

    // No inline-symlink limit and no 4.4BSD inode format marker.
    wr32(&mut img, SB + 1320, be, 0);
    wr32(&mut img, SB + 1324, be, 0);
    let time = rd32(&img, SB + 32, be);
    match dialect {
        Dialect::Old => {}
        Dialect::Sun => wr32(&mut img, SB + 1336, be, 0x7c26_9d38u32.wrapping_sub(time)),
        Dialect::SunX86 => wr32(&mut img, SB + 132, be, 0x7c26_9d38u32.wrapping_sub(time)),
    }

    for ino in 0..ipg {
        let at = table + ino * 128;
        let mode = if be {
            u16::from_be_bytes([img[at], img[at + 1]])
        } else {
            u16::from_le_bytes([img[at], img[at + 1]])
        };
        if mode == 0 {
            continue;
        }
        let (uid, gid) = (rd32(&img, at + 112, be), rd32(&img, at + 116, be));
        if dialect == Dialect::Old {
            wr16(&mut img, at + 4, be, uid as u16);
            wr16(&mut img, at + 6, be, gid as u16);
            wr32(&mut img, at + 112, be, 0);
            wr32(&mut img, at + 116, be, 0);
        } else {
            // Solaris: the short field saturates and the long one holds
            // the id; 112 is the shadow (ACL) inode.
            wr16(&mut img, at + 4, be, uid.min(0xffff) as u16);
            wr16(&mut img, at + 6, be, gid.min(0xffff) as u16);
            wr32(&mut img, at + 112, be, 0);
            wr32(&mut img, at + 116, be, uid);
            wr32(&mut img, at + 120, be, gid);
        }
        match mode & 0o170000 {
            0o020000 | 0o060000 if dialect != Dialect::Old => {
                // Linux dev_t to the SVR4 14-bit major / 18-bit minor;
                // SPARC keeps it in the first block slot, x86 in the second.
                let dev = rd32(&img, at + 40, be);
                let (major, minor) = ((dev >> 8) & 0xfff, (dev & 0xff) | ((dev >> 12) & 0xfff00));
                wr32(&mut img, at + 40, be, 0);
                let slot = if dialect == Dialect::Sun { 40 } else { 44 };
                wr32(&mut img, at + slot, be, (major << 18) | minor);
            }
            0o040000 => {
                let size = rd32(&img, at + if be { 12 } else { 8 }, be) as usize;
                for lbn in 0..size.div_ceil(bsize) {
                    assert!(lbn < 12);
                    let block = rd32(&img, at + 40 + lbn * 4, be) as usize * fsize;
                    let len = (size - lbn * bsize).min(bsize);
                    let mut rec = block;
                    while rec < block + len {
                        let reclen = if be {
                            u16::from_be_bytes([img[rec + 4], img[rec + 5]])
                        } else {
                            u16::from_le_bytes([img[rec + 4], img[rec + 5]])
                        } as usize;
                        assert!(reclen >= 8);
                        // type | namlen8 becomes namlen16.
                        let namlen = img[rec + 7];
                        wr16(&mut img, rec + 6, be, u16::from(namlen));
                        rec += reclen;
                    }
                }
            }
            _ => {}
        }
    }
    img
}

/// The derived images, for cross-checking with another implementation:
/// `UFS_WRITE_VARIANTS=<dir> cargo test --test ufs dialect` writes them.
fn export(name: &str, img: &[u8]) {
    if let Some(dir) = std::env::var_os("UFS_WRITE_VARIANTS") {
        std::fs::write(Path::new(&dir).join(name), img).unwrap();
    }
}

#[test]
fn dialect_solaris() {
    for (name, src, be, dialect) in [
        ("ufs_sun.img", V1_BE, true, Dialect::Sun),
        ("ufs_sunx86.img", V1_LE, false, Dialect::SunX86),
    ] {
        let img = convert(src, be, dialect);
        export(name, &img);
        let (mut fs, mut dev) = open(&img);
        assert_eq!(fs.flavour(), Flavour::Solaris, "{name}");
        assert_eq!((fs.version(), fs.is_big_endian()), (1, be));
        // Extended ids survive; device numbers come back in Linux layout.
        check_tree(&mut fs, &mut dev, name, (100_000, 200_000));
        // No `d_type` in the old record format.
        assert!(
            fs.raw_entries(&mut dev, "/")
                .unwrap()
                .iter()
                .all(|e| e.2 == 0)
        );
        let null = fs.inode_info(&mut dev, "dev/null").unwrap();
        assert_eq!(null.rdev_raw, (1 << 18) | 3);
        // SunOS 4 knows only the 16-bit ids.
        let mut dev = MemoryBackend::from_bytes(img.clone());
        let opts = Options {
            flavour: Some(Flavour::SunOs),
        };
        let mut fs = Ufs::open_with(&mut dev, opts).unwrap();
        assert_eq!(fs.flavour(), Flavour::SunOs);
        let w = fs.getattr(&mut dev, Path::new("wide")).unwrap();
        assert_eq!((w.uid, w.gid), (0xffff, 0xffff));
        assert_eq!(names(&fs, &mut dev, "dir"), ["hard3", "sub"]);
    }
    // A compressed 16-bit Solaris device number.
    let mut img = convert(V1_BE, true, Dialect::Sun);
    let (fs, mut dev) = open(&img);
    let ino = fs.inode_info(&mut dev, "dev/sda").unwrap().ino as usize;
    let table = rd32(&img, SB + 16, true) as usize * 512;
    wr32(&mut img, table + ino * 128 + 40, true, (8 << 8) | 17);
    let (mut fs, mut dev) = open(&img);
    let a = fs.getattr(&mut dev, Path::new("dev/sda")).unwrap();
    assert_eq!((a.kind, a.rdev), (EntryKind::Block, 0x811));
}

#[test]
fn dialect_old_bsd_and_nextstep() {
    for (name, src, be) in [
        ("ufs_old_le.img", V1_LE, false),
        ("ufs_old_be.img", V1_BE, true),
    ] {
        let img = convert(src, be, Dialect::Old);
        export(name, &img);
        let (mut fs, mut dev) = open(&img);
        assert_eq!(fs.flavour(), Flavour::OldBsd, "{name}");
        // 16-bit ids: 100000 and 200000 were truncated by the conversion.
        let wide = (100_000 & 0xffff, 200_000 & 0xffff);
        check_tree(&mut fs, &mut dev, name, wide);
        assert!(
            fs.raw_entries(&mut dev, "many")
                .unwrap()
                .iter()
                .all(|e| e.2 == 0)
        );
        for flavour in [Flavour::NextStep, Flavour::HpUx, Flavour::SunOs] {
            let mut dev = MemoryBackend::from_bytes(img.clone());
            let opts = Options {
                flavour: Some(flavour),
            };
            let mut fs = Ufs::open_with(&mut dev, opts).unwrap();
            assert_eq!(fs.flavour(), flavour);
            check_tree(&mut fs, &mut dev, name, wide);
        }
    }
    // Forcing the wrong dialect misreads the directory records (the type
    // byte lands in the name length) but stays well-behaved.
    let mut dev = MemoryBackend::from_bytes(V1_LE.to_vec());
    let opts = Options {
        flavour: Some(Flavour::OldBsd),
    };
    let mut fs = Ufs::open_with(&mut dev, opts).unwrap();
    assert!(fs.getattr(&mut dev, Path::new("wide")).is_err());
    assert!(names(&fs, &mut dev, "/").is_empty());
    // OpenStep reads like 4.4BSD.
    let mut dev = MemoryBackend::from_bytes(V1_BE.to_vec());
    let opts = Options {
        flavour: Some(Flavour::OpenStep),
    };
    let mut fs = Ufs::open_with(&mut dev, opts).unwrap();
    check_tree(&mut fs, &mut dev, "openstep", (100_000, 200_000));
    // UFS2 has one dialect; a forced one is ignored.
    let mut dev = MemoryBackend::from_bytes(V2_LE.to_vec());
    let opts = Options {
        flavour: Some(Flavour::Solaris),
    };
    let mut fs = Ufs::open_with(&mut dev, opts).unwrap();
    assert_eq!(fs.flavour(), Flavour::Bsd44);
    check_tree(&mut fs, &mut dev, "ufs2 forced", (100_000, 200_000));
}

#[test]
fn netbsd_ffsv2ea_magic() {
    // NetBSD marks FFSv2 filesystems that use the extended attribute area
    // with a magic of their own; nothing else differs.
    for (img, be) in [(V2_LE, false), (V2_BE, true)] {
        let mut img = img.to_vec();
        wr32(&mut img, SB + 1372, be, 0x1901_2038);
        let (mut fs, mut dev) = open(&img);
        assert_eq!((fs.version(), fs.is_big_endian()), (2, be));
        check_tree(&mut fs, &mut dev, "ffsv2ea", (100_000, 200_000));
    }
}

// ---------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------

/// Exercise every read path; any outcome but a panic or hang is fine.
fn walk(fs: &mut Ufs, dev: &mut MemoryBackend, path: &str, depth: u32, budget: &mut u32) {
    let Ok(entries) = fs.list_path(dev, path) else {
        return;
    };
    for e in entries {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let child = format!("{path}/{}", e.name);
        let _ = fs.xattrs(dev, &child);
        match e.kind {
            EntryKind::Dir if depth < 5 => walk(fs, dev, &child, depth + 1, budget),
            EntryKind::Regular => {
                if let Ok(mut r) = fs.open_file_reader(dev, &child) {
                    let mut buf = [0; 4096];
                    let _ = r.read(&mut buf);
                    let _ = r.seek(SeekFrom::End(-1));
                    let _ = r.read(&mut buf);
                    // Into each level of indirection.
                    for pos in [50_000u64, 5 << 20, 5 << 30, 1 << 44] {
                        let _ = r.seek(SeekFrom::Start(pos));
                        let _ = r.read(&mut buf);
                    }
                }
            }
            EntryKind::Symlink => {
                let _ = Ufs::read_symlink(fs, dev, &child);
            }
            _ => {}
        }
    }
}

fn exercise(img: Vec<u8>, budget: u32) {
    let mut dev = MemoryBackend::from_bytes(img);
    if !matches!(ufs::probe(&mut dev), Ok(true)) {
        return;
    }
    if let Ok(mut fs) = Ufs::open(&mut dev) {
        let _ = fs.statfs(&mut dev);
        let _ = fs.getattr(&mut dev, Path::new("/dir/../dir/sub/deep/leaf.txt"));
        let _ = fs.raw_entries(&mut dev, "/");
        let _ = fs.xattrs(&mut dev, "/");
        walk(&mut fs, &mut dev, "", 0, &mut { budget });
    }
}

#[test]
fn truncated_images_never_panic() {
    for (_, img, _, _) in SMALL {
        for len in (0..img.len()).step_by(1777) {
            exercise(img[..len].to_vec(), 400);
        }
        // Around the superblock and the inode table, byte by byte.
        for len in (SB..SB + 1400).chain(0x4000..0x4100).step_by(3) {
            exercise(img[..len].to_vec(), 40);
        }
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    let mut state = 0x9e37_79b9_u32;
    let mut next = move || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        state >> 8
    };
    for (tag, img, _, be) in SMALL {
        let fsize = rd32(img, SB + 52, be) as usize;
        let table = rd32(img, SB + 16, be) as usize * fsize;
        // Every superblock byte, several values each.
        for pos in SB..SB + 1376 {
            for value in [0xff, img[pos] ^ 0x01] {
                let mut bad = img.to_vec();
                bad[pos] = value;
                exercise(bad, 20);
            }
        }
        // The first inodes (root, directories, links, the indirect file)
        // byte by byte; the rest of the image sampled at random.
        let isize = if tag.starts_with("v2") { 256 } else { 128 };
        for pos in table + 2 * isize..table + 24 * isize {
            let mut bad = img.to_vec();
            bad[pos] ^= next() as u8 | 1;
            exercise(bad, 25);
        }
        for _ in 0..600 {
            let mut bad = img.to_vec();
            let pos = next() as usize % bad.len();
            bad[pos] ^= next() as u8 | 1;
            exercise(bad, 25);
        }
        // Whole words replaced with hostile values across the inode table
        // and the blocks after it (directories, indirect blocks).
        for pos in (table..(table + 40_000).min(img.len() - 8)).step_by(108) {
            for word in [0u32, 0xffff_ffff, 0x0001_0000] {
                let mut bad = img.to_vec();
                wr32(&mut bad, pos, be, word);
                exercise(bad, 25);
            }
        }
    }
}

#[test]
fn hostile_structures_are_bounded() {
    let table = rd32(V1_LE, SB + 16, false) as usize * 512;
    let inode = |fs: &Ufs, dev: &mut MemoryBackend, p: &str| {
        table + fs.inode_info(dev, p).unwrap().ino as usize * 128
    };
    let (fs, mut dev) = open(V1_LE);
    let (root, big, many) = (
        table + 2 * 128,
        inode(&fs, &mut dev, "indirect.bin"),
        inode(&fs, &mut dev, "many"),
    );

    // A directory claiming an absurd size.
    let mut img = V1_LE.to_vec();
    wr64(&mut img, many + 8, false, 1 << 40);
    let (fs, mut dev) = open(&img);
    assert!(fs.list_path(&mut dev, "many").is_err());
    assert_eq!(contents(&fs, &mut dev, "hello.txt"), b"hello ufs\n");

    // A directory with a hole.
    let mut img = V1_LE.to_vec();
    wr32(&mut img, many + 40, false, 0);
    let (fs, mut dev) = open(&img);
    let err = fs.list_path(&mut dev, "many").err().unwrap();
    assert!(err.to_string().contains("hole"), "{err}");

    // Indirect pointers that lead back to the indirect block itself, and
    // a file size far beyond the device: reads stay bounded and holes
    // read as zeros.
    let mut img = V1_LE.to_vec();
    let ind = rd32(&img, big + 88, false);
    wr32(&mut img, big + 92, false, ind);
    wr32(&mut img, big + 96, false, ind);
    wr64(&mut img, big + 8, false, 1 << 50);
    let (fs, mut dev) = open(&img);
    let mut r = fs.open_file_reader(&mut dev, "indirect.bin").unwrap();
    let mut buf = [0; 64];
    for pos in [0u64, 60_000, 5 << 20, 5 << 30, 1 << 45] {
        r.seek(SeekFrom::Start(pos)).unwrap();
        let _ = r.read(&mut buf);
    }
    // Past the reach of the triple indirect block.
    r.seek(SeekFrom::Start((1 << 50) - 64)).unwrap();
    assert!(r.read(&mut buf).is_err());

    // A block address outside the device.
    let mut img = V1_LE.to_vec();
    wr32(&mut img, big + 40, false, 0x7fff_fff0);
    let (fs, mut dev) = open(&img);
    let mut r = fs.open_file_reader(&mut dev, "indirect.bin").unwrap();
    assert!(r.read(&mut buf).is_err());
    r.seek(SeekFrom::Start(4096)).unwrap();
    r.read_exact(&mut buf).unwrap();
    assert_eq!(buf[..], lines(6400)[4096..4160]);

    // A sparse hole punched into a file reads as zeros.
    let mut img = V1_LE.to_vec();
    wr32(&mut img, big + 44, false, 0);
    let (fs, mut dev) = open(&img);
    let got = contents(&fs, &mut dev, "indirect.bin");
    let want = lines(6400);
    assert_eq!(got[..4096], want[..4096]);
    assert!(got[4096..8192].iter().all(|&b| b == 0));
    assert_eq!(got[8192..], want[8192..]);

    // Directory records with broken lengths are skipped, not followed.
    let rootblk = rd32(V1_LE, root + 40, false) as usize * 512;
    for reclen in [0u16, 1, 2, 7, 0xffff] {
        let mut img = V1_LE.to_vec();
        wr16(&mut img, rootblk + 12 + 4, false, reclen);
        let (fs, mut dev) = open(&img);
        let _ = fs.list_path(&mut dev, "/");
    }
    // A root that is not a directory, or unallocated, fails the open.
    for mode in [0o100644u16, 0] {
        let mut img = V1_LE.to_vec();
        wr16(&mut img, root, false, mode);
        let mut dev = MemoryBackend::from_bytes(img);
        assert!(Ufs::open(&mut dev).is_err());
    }
    // An entry naming an inode outside the table.
    let mut img = V1_LE.to_vec();
    wr32(&mut img, rootblk + 24, false, 0x00ff_ffff);
    let (fs, mut dev) = open(&img);
    assert!(fs.list_path(&mut dev, "/").is_err());
}

// ---------------------------------------------------------------------
// Double indirect blocks (compressed fixtures)
// ---------------------------------------------------------------------

#[cfg(feature = "zstd")]
mod big {
    use super::*;
    use fstool::compression::{Algo, decompress};

    pub fn image(name: &str) -> Vec<u8> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(name);
        let packed = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        decompress(Algo::Zstd, &packed, 64 << 20).unwrap()
    }

    /// Block `i` of `double.bin`: its index, then zeros.
    fn block(i: u32) -> Vec<u8> {
        let mut b = format!("block {i:08}\n").into_bytes();
        b.resize(4096, 0);
        b
    }

    #[test]
    fn double_indirect_file() {
        for (name, version, be) in [
            ("ufs_big_v1_le.img.zst", 1, false),
            ("ufs_big_v1_be.img.zst", 1, true),
            ("ufs_big_v2_le.img.zst", 2, false),
            ("ufs_big_v2_be.img.zst", 2, true),
        ] {
            let img = image(name);
            let (mut fs, mut dev) = open(&img);
            assert_eq!((fs.version(), fs.is_big_endian()), (version, be), "{name}");
            assert_eq!(names(&fs, &mut dev, "/"), ["double.bin", "small.txt"]);
            assert_eq!(contents(&fs, &mut dev, "small.txt"), b"beside\n");
            // 12 direct + 1024 (UFS1) or 512 (UFS2) single-indirect blocks
            // come before the double indirect tree; 1100 blocks cross it.
            let got = contents(&fs, &mut dev, "double.bin");
            assert_eq!(got.len(), 1100 * 4096, "{name}");
            for (i, chunk) in got.chunks(4096).enumerate() {
                assert_eq!(chunk, block(i as u32), "{name} block {i}");
            }
            let a = fs.getattr(&mut dev, Path::new("double.bin")).unwrap();
            // Data, the single and the double indirect block, and the
            // second-level blocks under the latter: one of 1024 pointers
            // for 64 blocks, or two of 512 for 576.
            let meta = if version == 1 { 3 } else { 4 };
            assert_eq!(a.blocks, (1100 + meta) * 8, "{name}");

            let mut r = fs.open_file_ro(&mut dev, Path::new("double.bin")).unwrap();
            let mut buf = [0; 15];
            for i in [1099u32, 0, 11, 12, 523, 524, 525, 1035, 1036, 1037, 600] {
                r.seek(SeekFrom::Start(u64::from(i) * 4096)).unwrap();
                r.read_exact(&mut buf).unwrap();
                assert_eq!(buf[..], block(i)[..15], "{name} block {i}");
            }
        }
    }

    #[test]
    fn big_images_survive_damage() {
        let img = image("ufs_big_v1_le.img.zst");
        let table = rd32(&img, SB + 16, false) as usize * 512;
        let mut state = 0x1234_5678_u32;
        // The inode table and the indirect blocks sit among zero-filled
        // data blocks: hit every non-zero word outside the block labels.
        let words: Vec<usize> = (table..img.len() - 4)
            .step_by(4)
            .filter(|&p| img[p..p + 4] != [0; 4] && !img[p & !4095..].starts_with(b"block "))
            .collect();
        assert!(words.len() > 1100);
        for pos in words.into_iter().step_by(3) {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let mut bad = img.clone();
            bad[pos + (state >> 30) as usize] ^= (state >> 16) as u8 | 1;
            exercise(bad, 20);
        }
    }

    // -----------------------------------------------------------------
    // Filesystems written by a FreeBSD kernel
    // -----------------------------------------------------------------

    fn marker(blk: u64) -> Vec<u8> {
        format!("marker {blk}\n").into_bytes()
    }

    /// The tree `ufs_mkfixtures_freebsd.sh` puts on every image; `triple`
    /// is the first logical block behind the triple indirect pointer.
    fn check_freebsd(fs: &mut Ufs, dev: &mut MemoryBackend, tag: &str, triple: u64) {
        assert_eq!(contents(fs, dev, "hello.txt"), b"hello freebsd\n", "{tag}");
        assert_eq!(contents(fs, dev, "dir/hard"), b"hello freebsd\n");
        assert_eq!(contents(fs, dev, "frag.bin"), lines(625), "{tag}");
        assert_eq!(contents(fs, dev, "indirect.bin"), lines(6400), "{tag}");
        assert_eq!(contents(fs, dev, "locked"), b"locked\n");
        // `dd seek=3`: three blocks of hole, then a fragment.
        let mut holed = vec![0; 3 * 4096];
        holed.extend_from_slice(b"tail\n");
        assert_eq!(contents(fs, dev, "holed.bin"), holed, "{tag}");
        assert_eq!(names(fs, dev, "dir"), ["hard", "sub"]);

        assert_eq!(
            Ufs::read_symlink(fs, dev, "short-link").unwrap(),
            "hello.txt"
        );
        assert_eq!(
            Ufs::read_symlink(fs, dev, "long-link").unwrap(),
            format!("/long/{}", "e".repeat(200))
        );

        let mut attr = |p: &str| fs.getattr(dev, Path::new(p)).unwrap();
        let h = attr("hello.txt");
        assert_eq!(
            (h.mode, h.nlink, h.size, h.mtime),
            (0o644, 2, 14, 981_173_106)
        );
        assert_eq!(h.inode, attr("dir/hard").inode);
        let o = attr("owned");
        assert_eq!((o.mode, o.uid, o.gid, o.size), (0o4750, 1001, 2002, 6));
        let s = attr(".snap");
        assert_eq!((s.kind, s.mode, s.gid), (EntryKind::Dir, 0o775, 5));
        assert_eq!(attr("fifo").kind, EntryKind::Fifo);
        let c = attr("cdev");
        assert_eq!((c.kind, c.rdev, c.mode), (EntryKind::Char, 0x103, 0o644));
        assert_eq!(attr("short-link").mode, 0o755);
        // 5000 bytes: a block and two fragments. 12293: a fragment.
        assert_eq!(attr("frag.bin").blocks, 10);
        assert_eq!(attr("holed.bin").blocks, 9);
        // `chflags uchg`.
        assert_eq!(fs.inode_info(dev, "locked").unwrap().flags, 2);

        // One marker each behind the direct, single, double and triple
        // indirect pointers; everything between is a hole.
        let last = triple + 7;
        let size = last * 4096 + marker(last).len() as u64;
        let sp = fs.getattr(dev, Path::new("sparse.bin")).unwrap();
        assert_eq!(sp.size, size, "{tag}");
        // Four data blocks, one single, two double, three triple-level.
        assert_eq!(sp.blocks, 10 * 8, "{tag}");
        let mut r = fs.open_file_reader(dev, "sparse.bin").unwrap();
        for blk in [last, 0, 20, 1500] {
            let want = marker(blk);
            let mut buf = vec![0; 4096];
            r.seek(SeekFrom::Start(blk * 4096)).unwrap();
            let n = r.read(&mut buf).unwrap();
            assert_eq!(n, if blk == last { want.len() } else { 4096 });
            assert_eq!(buf[..want.len()], want, "{tag} block {blk}");
            assert!(buf[want.len()..].iter().all(|&b| b == 0));
        }
        for blk in [1, 11, 12, 19, 21, 1499, 1501, 200_000, triple, last - 1] {
            let mut buf = [1; 4096];
            r.seek(SeekFrom::Start(blk * 4096)).unwrap();
            r.read_exact(&mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0), "{tag} hole {blk}");
        }
        r.seek(SeekFrom::End(-3)).unwrap();
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, marker(last)[marker(last).len() - 3..]);
    }

    #[test]
    fn freebsd_ufs1() {
        let img = image("ufs_fbsd_ufs1.img.zst");
        let (mut fs, mut dev) = open(&img);
        assert_eq!((fs.version(), fs.is_big_endian()), (1, false));
        assert_eq!(fs.flavour(), Flavour::Bsd44);
        assert_eq!(fs.superblock_offset(), 8192);
        assert_eq!(fs.volume_name(), "fbsdufs1");
        assert_eq!(fs.last_mount_point(), "/mnt");
        assert!(fs.is_clean());
        assert_eq!(fs.flags() & 0xa, 0);
        assert_eq!(
            names(&fs, &mut dev, "/"),
            [
                ".snap",
                "cdev",
                "dir",
                "fifo",
                "frag.bin",
                "hello.txt",
                "holed.bin",
                "indirect.bin",
                "locked",
                "long-link",
                "owned",
                "short-link",
                "sparse.bin",
            ]
        );
        // 12 direct + 1024 single + 1024 * 1024 double-indirect blocks.
        check_freebsd(&mut fs, &mut dev, "ufs1", 12 + 1024 + 1024 * 1024);
        assert_eq!(fs.getattr(&mut dev, Path::new("/")).unwrap().nlink, 4);
        // Four cylinder groups: directories were spread over them.
        let ino = |fs: &mut Ufs, dev: &mut MemoryBackend, p: &str| {
            fs.getattr(dev, Path::new(p)).unwrap().inode
        };
        assert_eq!(ino(&mut fs, &mut dev, "dir"), 3168);
        assert_eq!(ino(&mut fs, &mut dev, "dir/sub"), 1056);
        assert_eq!(ino(&mut fs, &mut dev, "dir/sub/leaf"), 1057);
        let i = fs.inode_info(&mut dev, "frag.bin").unwrap();
        assert_eq!((i.mtime.sec, i.mtime.nsec), (1_798_453_661, 886_033_000));
        assert_eq!(i.birthtime, None);
        // `df -i` in the guest: 3503 KiB, 110 used, 3113 available; 16
        // inodes used, 4206 free.
        let st = fs.statfs(&mut dev).unwrap();
        assert_eq!((st.block_size, st.blocks), (512, 7007));
        assert_eq!((st.blocks - st.blocks_free) / 2, 110);
        assert_eq!(st.blocks_avail / 2, 3113);
        assert_eq!((st.inodes - st.inodes_free, st.inodes_free), (16, 4206));
        assert!(fs.xattrs(&mut dev, "hello.txt").unwrap().is_empty());
    }

    #[test]
    fn freebsd_ufs2_journal_extattr_snapshot() {
        let img = image("ufs_fbsd_ufs2.img.zst");
        let (mut fs, mut dev) = open(&img);
        assert_eq!((fs.version(), fs.is_big_endian()), (2, false));
        // newfs puts the UFS2 superblock at 64 KiB.
        assert_eq!(fs.superblock_offset(), 65536);
        assert_eq!(fs.volume_name(), "fbsdufs2");
        assert!(fs.is_clean());
        // Soft updates with journaling.
        assert_eq!(fs.flags() & 0xa, 0xa);
        let root = names(&fs, &mut dev, "/");
        assert!(root.contains(&".sujournal".to_string()));
        assert_eq!(root.len(), 14);
        // 12 direct + 512 single + 512 * 512 double-indirect blocks.
        check_freebsd(&mut fs, &mut dev, "ufs2", 12 + 512 + 512 * 512);

        let j = fs.inode_info(&mut dev, ".sujournal").unwrap();
        // SF_NOUNLINK, SF_IMMUTABLE, UF_NODUMP.
        assert_eq!((j.size, j.mode, j.flags), (4 << 20, 0o100400, 0x12_0001));
        // Nanosecond and birth times, as `stat -f '%Fm %FB'` printed them.
        let i = fs.inode_info(&mut dev, "frag.bin").unwrap();
        assert_eq!((i.mtime.sec, i.mtime.nsec), (1_798_453_663, 317_700_000));
        let b = i.birthtime.unwrap();
        assert_eq!((b.sec, b.nsec), (1_798_453_663, 305_937_000));
        let h = fs.inode_info(&mut dev, "hello.txt").unwrap();
        assert_eq!(h.birthtime.unwrap().sec, 981_173_106);
        assert_eq!(fs.getattr(&mut dev, Path::new("dir")).unwrap().inode, 24624);

        // setextattr: four small attributes and one of 6000 bytes, which
        // pushes the attribute area into its second block.
        let mut x = fs.xattrs(&mut dev, "/hello.txt").unwrap();
        x.sort_by(|a, b| a.name.cmp(&b.name));
        let got: Vec<_> = x.iter().map(|p| (p.name.as_str(), &p.value[..])).collect();
        let big = lines(750);
        assert_eq!(
            got,
            [
                ("system.sysattr", &b"system value"[..]),
                ("user.big", &big[..]),
                ("user.comment", b"hello attr"),
                ("user.empty", b""),
                ("user.second", b"two"),
            ]
        );
        assert!(h.ext_size > 6000 && h.blocks == 13);
        let x = fs.xattrs(&mut dev, "dir").unwrap();
        assert_eq!(x.len(), 1);
        assert_eq!(
            (x[0].name.as_str(), &x[0].value[..]),
            ("user.dirattr", &b"on a directory"[..])
        );
        // On the link itself; its short target stays in the inode.
        let x = fs.xattrs(&mut dev, "short-link").unwrap();
        assert_eq!(
            (x[0].name.as_str(), &x[0].value[..]),
            ("user.linkattr", &b"on a symlink"[..])
        );
        assert!(fs.xattrs(&mut dev, "frag.bin").unwrap().is_empty());
        assert!(
            Filesystem::list_xattrs(&mut fs, &mut dev, Path::new("dir"))
                .unwrap()
                .len()
                == 1
        );

        // The snapshot reads as the image of the filesystem at the time
        // `mksnap_ffs` ran: open it as a device of its own.
        let s = fs.inode_info(&mut dev, ".snap/s1").unwrap();
        assert_eq!((s.size, s.flags & 0x20_0000), (33_558_528, 0x20_0000));
        let snap = contents(&fs, &mut dev, ".snap/s1");
        let (mut inner, mut sdev) = open(&snap[..32 << 20]);
        assert_eq!(inner.volume_name(), "fbsdufs2");
        check_freebsd(&mut inner, &mut sdev, "snapshot", 12 + 512 + 512 * 512);
        assert_eq!(inner.xattrs(&mut sdev, "hello.txt").unwrap().len(), 5);
    }

    #[test]
    fn freebsd_unclean_journaled() {
        // The VM was killed with this filesystem mounted and journal
        // records pending. Nothing is replayed; what had reached the disk
        // reads normally.
        let img = image("ufs_fbsd_dirty.img.zst");
        let (mut fs, mut dev) = open(&img);
        assert_eq!(fs.version(), 2);
        assert_eq!(fs.volume_name(), "dirty");
        assert!(!fs.is_clean());
        assert_eq!(fs.flags() & 0xa, 0xa);
        check_freebsd(&mut fs, &mut dev, "dirty", 12 + 512 + 512 * 512);
    }

    #[test]
    fn freebsd_images_survive_damage() {
        let mut state = 0x0bad_cafe_u32;
        for name in ["ufs_fbsd_ufs1.img.zst", "ufs_fbsd_ufs2.img.zst"] {
            let img = image(name);
            // Superblock, inode tables, directories, indirect and
            // attribute blocks: every tenth non-zero word outside the
            // bulk file data.
            let words: Vec<usize> = (0..img.len() - 4)
                .step_by(4)
                .filter(|&p| {
                    img[p..p + 4] != [0; 4] && !img[p..p + 4].iter().all(u8::is_ascii_digit)
                })
                .collect();
            for pos in words
                .into_iter()
                .step_by(if name.contains("ufs1") { 2500 } else { 40 })
            {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let mut bad = img.clone();
                bad[pos + (state >> 30) as usize] ^= (state >> 16) as u8 | 1;
                exercise(bad, 30);
            }
        }
    }
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    for img in [
        &include_bytes!("ufs_v1_be.img")[..],
        &include_bytes!("ufs_v2_le.img")[..],
    ] {
        let mut dev = fstool::block::MemoryBackend::from_bytes(img.to_vec());
        assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Ufs);
        let mut any = AnyFs::open(&mut dev).unwrap();
        assert_eq!(any.kind_string(), "ufs");
        assert!(!any.list(&mut dev, "/").unwrap().is_empty());
    }
}
