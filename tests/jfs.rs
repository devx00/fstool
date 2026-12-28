#![cfg(all(feature = "jfs", feature = "zstd"))]
//! JFS read support against volumes written by the Linux kernel.
//!
//! Every fixture is produced by `tests/jfs_mkfixtures.sh`, run inside a
//! privileged Linux container (never on the host):
//!
//! - jfsutils 1.1.15 (`jfs_mkfs`, `jfs_fsck -n` as a sanity check),
//! - `jfs.ko` of Linux 6.8.0-100-generic (Ubuntu 24.04,
//!   linux-modules-extra), loop mounts with `noatime`,
//! - attr 2.5.2 (`setfattr`), acl 2.3.2 (`setfacl`), zstd 1.5.5
//!   (`zstd -19`).
//!
//! Fixtures:
//! - `jfs_linux.img.zst`: `jfs_mkfs -q -L fixlinux` on 56 MiB, inline log,
//!   directory index. Inline / one-leaf / internal+internal+leaf dtrees
//!   with freed index cookies, 255-byte and Unicode names, hard links,
//!   in-inode and extent symlinks, devices, fifo, socket, inline and
//!   extent EAs (user, trusted, security, POSIX ACLs), dense and sparse
//!   files whose xtrees are in the inode, one leaf level deep, and
//!   internal + internal + leaf deep.
//! - `jfs_os2.img.zst`: `jfs_mkfs -q -O` (case-insensitive OS/2 flavour).
//! - `jfs_legacy.img.zst`: `jfs_mkfs`, then the directory-index flag
//!   cleared in both superblocks before the first mount, so the kernel
//!   wrote the older 13-character leaf entries.
//! - `jfs_inlog_dirty.img.zst`: inline-log volume copied while mounted.
//! - `jfs_extlog.img.zst`, `jfs_extlog_dirty.img.zst`: volume with an
//!   external journal (`jfs_mkfs -j`), after a clean unmount and copied
//!   while mounted. The journal device is not part of the fixtures.
//! - `jfs_*.expect.zst`: what the kernel reported for every path of the
//!   mounted volume (lstat, cksum, readlink, getfattr); see the script.
//!
//! Hand-made variants, because neither jfsutils nor the Linux driver can
//! produce them: block sizes below 4096 (the kernel fixtures re-addressed
//! in 512/1024/2048-byte blocks by `reblock`), inline file data (a
//! kernel-written inode patched), and addresses above 32 bits (one extent
//! of a kernel fixture moved, served by a sparse test device).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use fstool::block::BlockDevice;
use fstool::compression::{Algo, decompress};
use fstool::fs::jfs::{self, Jfs, LogLocation, NameEncoding, Options};
use fstool::fs::{EntryKind, Filesystem};

// ---------------------------------------------------------------------
// Fixtures and the test device
// ---------------------------------------------------------------------

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(name);
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    decompress(Algo::Zstd, &raw, 128 << 20).expect("fixture decompresses")
}

fn image(name: &str) -> Arc<Vec<u8>> {
    Arc::new(fixture(&format!("jfs_{name}.img.zst")))
}

/// A read-only view of an image: optionally truncated, with single bytes
/// replaced, and with one extra block of data far beyond its end.
struct Dev {
    base: Arc<Vec<u8>>,
    len: u64,
    patches: Vec<(u64, u8)>,
    high: Option<(u64, Vec<u8>)>,
}

impl Dev {
    fn new(base: &Arc<Vec<u8>>) -> Self {
        Self {
            base: base.clone(),
            len: base.len() as u64,
            patches: Vec::new(),
            high: None,
        }
    }
}

impl Read for Dev {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("positional reads only"))
    }
}
impl Write for Dev {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("read-only"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Seek for Dev {
    fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
        Err(io::Error::other("positional reads only"))
    }
}

impl BlockDevice for Dev {
    fn block_size(&self) -> u32 {
        512
    }
    fn total_size(&self) -> u64 {
        match &self.high {
            Some((at, data)) => at + data.len() as u64,
            None => self.len,
        }
    }
    fn sync(&mut self) -> fstool::Result<()> {
        Ok(())
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> fstool::Result<()> {
        let end = offset + buf.len() as u64;
        if let Some((at, data)) = &self.high
            && offset >= *at
        {
            let o = (offset - at) as usize;
            buf.copy_from_slice(&data[o..o + buf.len()]);
            return Ok(());
        }
        if end > self.len {
            return Err(fstool::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size: self.len,
            });
        }
        buf.copy_from_slice(&self.base[offset as usize..end as usize]);
        for &(pos, value) in &self.patches {
            if pos >= offset && pos < end {
                buf[(pos - offset) as usize] = value;
            }
        }
        Ok(())
    }
}

fn open(base: &Arc<Vec<u8>>) -> (Jfs, Dev) {
    let mut dev = Dev::new(base);
    assert!(jfs::probe(&mut dev).unwrap());
    let fs = jfs::open(&mut dev).unwrap();
    (fs, dev)
}

// ---------------------------------------------------------------------
// The kernel's view of the volume
// ---------------------------------------------------------------------

struct Row {
    path: String,
    kind: EntryKind,
    mode: u16,
    uid: u32,
    gid: u32,
    nlink: u32,
    size: u64,
    atime: u32,
    mtime: u32,
    ctime: u32,
    ino: u32,
    rdev: u32,
    blocks: u64,
    data: String,
    xattrs: Vec<(String, Vec<u8>)>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn manifest(name: &str) -> Vec<Row> {
    let text = String::from_utf8(fixture(&format!("jfs_{name}.expect.zst"))).unwrap();
    text.lines()
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 15, "{line}");
            let (major, minor) = f[11].split_once(':').unwrap();
            let (major, minor): (u32, u32) = (major.parse().unwrap(), minor.parse().unwrap());
            Row {
                path: if f[0] == "." {
                    String::new()
                } else {
                    f[0].to_string()
                },
                kind: match f[1] {
                    "f" => EntryKind::Regular,
                    "d" => EntryKind::Dir,
                    "l" => EntryKind::Symlink,
                    "c" => EntryKind::Char,
                    "b" => EntryKind::Block,
                    "p" => EntryKind::Fifo,
                    "s" => EntryKind::Socket,
                    other => panic!("type {other}"),
                },
                mode: u16::from_str_radix(f[2], 8).unwrap(),
                uid: f[3].parse().unwrap(),
                gid: f[4].parse().unwrap(),
                nlink: f[5].parse().unwrap(),
                size: f[6].parse().unwrap(),
                atime: f[7].parse().unwrap(),
                mtime: f[8].parse().unwrap(),
                ctime: f[9].parse().unwrap(),
                ino: f[10].parse().unwrap(),
                // The kernel's 32-bit dev_t encoding.
                rdev: (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12),
                blocks: f[12].parse().unwrap(),
                data: f[13].to_string(),
                xattrs: if f[14] == "-" {
                    Vec::new()
                } else {
                    f[14]
                        .split(';')
                        .map(|x| {
                            let (n, v) = x.split_once('=').unwrap();
                            (n.to_string(), unhex(v))
                        })
                        .collect()
                },
            }
        })
        .collect()
}

/// POSIX `cksum`.
fn cksum(data: &[u8]) -> u32 {
    let step = |crc: u32, byte: u8| {
        let mut c = crc ^ (u32::from(byte) << 24);
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04C1_1DB7
            } else {
                c << 1
            };
        }
        c
    };
    let mut crc = data.iter().fold(0, |c, &b| step(c, b));
    let mut len = data.len();
    while len != 0 {
        crc = step(crc, len as u8);
        len >>= 8;
    }
    !crc
}

fn readlink(fs: &mut Jfs, dev: &mut Dev, path: &Path) -> fstool::Result<std::path::PathBuf> {
    Filesystem::read_symlink(fs, dev, path)
}

fn contents(fs: &mut Jfs, dev: &mut Dev, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut r = fs.open_file_ro(dev, Path::new(path)).unwrap();
    let len = r.len();
    r.read_to_end(&mut out).unwrap();
    assert_eq!(out.len() as u64, len, "{path}");
    out
}

/// Compare everything the reader reports with what the kernel reported.
fn check_manifest(fs: &mut Jfs, dev: &mut Dev, rows: &[Row]) {
    let mut children: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for row in rows.iter().filter(|r| !r.path.is_empty()) {
        let parent = row.path.rsplit_once('/').map_or("", |(p, _)| p);
        children.entry(parent).or_default().push(row);
    }
    for row in rows {
        let path = format!("/{}", row.path);
        let p = Path::new(&path);
        let a = fs.getattr(dev, p).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(a.kind, row.kind, "{path}");
        assert_eq!(a.mode, row.mode, "{path} mode");
        assert_eq!((a.uid, a.gid), (row.uid, row.gid), "{path} owner");
        assert_eq!(a.nlink, row.nlink, "{path} nlink");
        assert_eq!(a.size, row.size, "{path} size");
        assert_eq!(
            (a.atime, a.mtime, a.ctime),
            (row.atime, row.mtime, row.ctime),
            "{path} times"
        );
        assert_eq!(a.inode, row.ino, "{path} inode");
        assert_eq!(a.rdev, row.rdev, "{path} rdev");
        assert_eq!(a.blocks, row.blocks, "{path} blocks");

        let mut xattrs: Vec<_> = fs
            .list_xattrs(dev, p)
            .unwrap()
            .into_iter()
            .map(|x| (x.name, x.value))
            .collect();
        xattrs.sort();
        assert_eq!(xattrs, row.xattrs, "{path} xattrs");

        match row.kind {
            EntryKind::Regular => {
                let data = contents(fs, dev, &path);
                assert_eq!(
                    format!("{}:{}", cksum(&data), data.len()),
                    row.data,
                    "{path} data"
                );
            }
            EntryKind::Symlink => {
                let target = readlink(fs, dev, p).unwrap();
                assert_eq!(target.to_str().unwrap(), row.data, "{path} target");
            }
            EntryKind::Dir => {
                let mut got: Vec<_> = fs
                    .list(dev, p)
                    .unwrap()
                    .into_iter()
                    .map(|e| (e.name, e.inode, e.kind, e.size))
                    .collect();
                got.sort_by(|a, b| a.0.cmp(&b.0));
                let mut want: Vec<_> = children
                    .get(row.path.as_str())
                    .map(|v| v.as_slice())
                    .unwrap_or(&[])
                    .iter()
                    .map(|r| {
                        let name = r.path.rsplit('/').next().unwrap().to_string();
                        let size = if r.kind == EntryKind::Regular {
                            r.size
                        } else {
                            0
                        };
                        (name, r.ino, r.kind, size)
                    })
                    .collect();
                want.sort_by(|a, b| a.0.cmp(&b.0));
                assert_eq!(got, want, "{path} listing");
            }
            _ => {}
        }
    }
}

fn row<'a>(rows: &'a [Row], path: &str) -> &'a Row {
    rows.iter()
        .find(|r| r.path == path)
        .unwrap_or_else(|| panic!("{path} missing from the manifest"))
}

// ---------------------------------------------------------------------
// Raw access to the images, for structure checks and hand-made variants
// ---------------------------------------------------------------------

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
/// `(address, length)` of the extent descriptor at `o`.
fn pxd(b: &[u8], o: usize) -> (u64, u32) {
    let la = le32(b, o);
    (
        (u64::from(la >> 24) << 32) | u64::from(le32(b, o + 4)),
        la & 0xff_ffff,
    )
}
fn put_pxd(b: &mut [u8], o: usize, addr: u64, len: u32) {
    assert!(len < 1 << 24 && addr < 1 << 40);
    put32(b, o, len | ((addr >> 32) as u32) << 24);
    put32(b, o + 4, addr as u32);
}

/// Byte offset of fileset inode `ino` in a kernel-written 4 KiB image.
/// (Aggregate inodes carry fileset 1, file data never looks like this.)
fn find_inode(img: &[u8], ino: u32) -> usize {
    (0..img.len() - 511)
        .step_by(512)
        .find(|&o| le32(img, o + 4) == 16 && le32(img, o + 8) == ino && le32(img, o + 40) != 0)
        .unwrap_or_else(|| panic!("inode {ino} not found"))
}

const BT_LEAF: u8 = 2;
const BT_INTERNAL: u8 = 4;

/// Flags of each level of an xtree or dtree, root first, following the
/// first child. `first` is the byte offset of the first child descriptor
/// within a page of that tree type.
fn levels(img: &[u8], root: usize, dtree: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut page = root;
    let mut is_root = true;
    loop {
        let flag = img[page + 16];
        out.push(flag & (BT_LEAF | BT_INTERNAL));
        if flag & BT_INTERNAL == 0 {
            return out;
        }
        let at = if !dtree {
            page + 32 + 8
        } else {
            let stbl = if is_root {
                page + 24
            } else {
                page + usize::from(img[page + 21]) * 32
            };
            page + usize::from(img[stbl]) * 32
        };
        page = pxd(img, at).0 as usize * 4096;
        is_root = false;
    }
}

// ---------------------------------------------------------------------
// linux: the default Linux flavour
// ---------------------------------------------------------------------

#[test]
fn linux_volume_matches_the_kernel() {
    let img = image("linux");
    let rows = manifest("linux");
    let (mut fs, mut dev) = open(&img);
    assert_eq!(fs.label(), "fixlinux");
    assert_eq!(fs.block_size(), 4096);
    assert_eq!(fs.version(), 1);
    assert!(!fs.case_insensitive());
    assert!(fs.has_dir_index());
    assert!(!fs.log_dirty());
    assert!(matches!(fs.log_location(), LogLocation::Inline { .. }));
    check_manifest(&mut fs, &mut dev, &rows);

    // The manifest really covers what the task names.
    assert_eq!(row(&rows, "hl_a").nlink, 3);
    assert_eq!(row(&rows, "hl_a").ino, row(&rows, "dir_inline/hl_b").ino);
    assert_eq!(row(&rows, "sl_255").size, 255);
    assert_eq!(row(&rows, "sl_256").size, 256);
    assert_eq!(row(&rows, "sl_long").size, 1000);
    assert_eq!(
        row(&rows, "chr_big").rdev,
        (240 << 8) | 0x70 | (0x111 << 20)
    );
    assert_eq!(row(&rows, "xa_extent").xattrs.len(), 5);
    assert_eq!(row(&rows, "xa_extent").xattrs[3].1.len(), 3000);
    assert_eq!(row(&rows, "xa_inline").xattrs.len(), 1);
    assert_eq!(row(&rows, "xa_link").xattrs.len(), 1);
    assert_eq!(row(&rows, "frag_deep").size, 40_000_000);
    // 4500 data blocks plus the xtree pages.
    assert!((4500 * 8..4600 * 8).contains(&row(&rows, "frag_deep").blocks));
    assert_eq!(row(&rows, "hole_only").blocks, 0);
    let names: BTreeSet<&str> = rows
        .iter()
        .filter_map(|r| r.path.strip_prefix("names/"))
        .collect();
    assert!(names.contains(format!("{:0255}", 7).as_str()));
    assert!(names.contains("ж".repeat(127).as_str()));
    assert!(names.contains("漢".repeat(85).as_str()));
    assert!(names.contains("Привет мир.txt"));
    assert!(names.contains("каталог/файл"));
    let big = rows
        .iter()
        .filter(|r| r.path.starts_with("dir_big/"))
        .count();
    assert_eq!(big, 1600 - 124 + 40 + 2);

    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(st.block_size, 4096);
    assert!(st.blocks > 13_000 && st.blocks <= 56 * 256, "{}", st.blocks);
    assert!(st.blocks_free > 0 && st.blocks_free < st.blocks - 4500);
    assert!(st.inodes_free < st.inodes);
    assert_eq!(st.name_max, 255);
}

#[test]
fn linux_tree_shapes() {
    let img = image("linux");
    let rows = manifest("linux");
    let inode = |path: &str| find_inode(&img, row(&rows, path).ino);
    let xt = |path: &str| levels(&img, inode(path) + 224, false);
    let dt = |path: &str| levels(&img, inode(path) + 224, true);
    assert_eq!(xt("sparse_small"), [BT_LEAF]);
    assert_eq!(xt("dense"), [BT_LEAF]);
    assert_eq!(xt("frag_leaf"), [BT_INTERNAL, BT_LEAF]);
    assert_eq!(xt("frag_deep"), [BT_INTERNAL, BT_INTERNAL, BT_LEAF]);
    assert_eq!(dt("dir_inline"), [BT_LEAF]);
    assert_eq!(dt("dir_leaf"), [BT_INTERNAL, BT_LEAF]);
    assert_eq!(dt("dir_big"), [BT_INTERNAL, BT_INTERNAL, BT_LEAF]);
    // Inline EA next to an xtree that needed the room.
    assert_eq!(xt("xa_frag"), [BT_INTERNAL, BT_LEAF]);
}

/// Expected bytes of a file written by `frag.pl`: block `b` holds its
/// number 512 times when `written(b)`, zeros otherwise.
fn pattern(pos: u64, len: usize, size: u64, written: impl Fn(u64) -> bool) -> Vec<u8> {
    (pos..(pos + len as u64).min(size))
        .map(|p| {
            let b = p / 4096;
            if written(b) {
                b.to_le_bytes()[(p % 8) as usize]
            } else {
                0
            }
        })
        .collect()
}

/// Path, size, and which blocks `frag.pl` wrote.
type Case<'a> = (&'a str, u64, &'a dyn Fn(u64) -> bool);

#[test]
fn sparse_files_seek_and_read() {
    let img = image("linux");
    let (mut fs, mut dev) = open(&img);
    let deep = |b: u64| b >= 3 && b % 2 == 1 && b < 3 + 9000;
    let leaf = |b: u64| b % 2 == 1 && b < 800;
    let small = |b: u64| matches!(b, 2 | 7 | 12);
    let cases: [Case<'_>; 5] = [
        ("/frag_deep", 40_000_000, &deep),
        ("/frag_leaf", 799 * 4096 + 4096, &leaf),
        ("/sparse_small", 100_000, &small),
        ("/dense", 1 << 20, &|b| b < 256),
        ("/hole_only", 5_000_000, &|_| false),
    ];
    for (path, size, written) in cases {
        let mut r = fs.open_file_ro(&mut dev, Path::new(path)).unwrap();
        assert_eq!(r.len(), size, "{path}");
        let mut seed = 0x1234_5678_9abc_def0u64;
        for i in 0..300 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let pos = (seed >> 16) % (size + 100);
            let len = [1, 7, 4096, 4097, 10_000, 70_000][i % 6];
            r.seek(SeekFrom::Start(pos)).unwrap();
            let mut buf = vec![0xAA; len];
            let mut got = 0;
            while got < len {
                let n = r.read(&mut buf[got..]).unwrap();
                if n == 0 {
                    break;
                }
                got += n;
            }
            assert_eq!(
                &buf[..got],
                &pattern(pos, len, size, written)[..],
                "{path} at {pos}+{len}"
            );
        }
        assert_eq!(r.seek(SeekFrom::End(-1)).unwrap(), size - 1);
        assert!(r.seek(SeekFrom::Current(-(size as i64) - 1)).is_err());
    }
}

#[test]
fn directory_index_table_resolves_every_entry() {
    let img = image("linux");
    let (mut fs, mut dev) = open(&img);
    // (directory, cookies freed by the unlinks in the fixture script)
    for (dir, freed) in [
        ("/", 0),
        ("/dir_inline", 0),
        ("/dir_leaf", 2),
        ("/dir_big", 124),
        ("/names", 0),
    ] {
        let listed: BTreeSet<(String, u32)> = fs
            .list(&mut dev, Path::new(dir))
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.inode))
            .collect();
        let end = fs.dir_index_end(&mut dev, dir).unwrap();
        let mut by_index = BTreeSet::new();
        let mut unused = 0;
        for index in 2..end {
            match fs.dir_entry_by_index(&mut dev, dir, index).unwrap() {
                Some(e) => assert!(by_index.insert((e.name, e.inode)), "{dir} {index}"),
                None => unused += 1,
            }
        }
        assert_eq!(by_index, listed, "{dir}");
        assert_eq!(unused, freed, "{dir}");
        for index in [0, 1, end, u32::MAX] {
            assert!(
                fs.dir_entry_by_index(&mut dev, dir, index)
                    .unwrap()
                    .is_none()
            );
        }
    }
    assert!(fs.dir_index_end(&mut dev, "/hello.txt").is_err());
    // The table left the inode only where it had to.
    assert!(fs.dir_index_end(&mut dev, "/dir_inline").unwrap() <= 14);
    assert!(fs.dir_index_end(&mut dev, "/dir_big").unwrap() > 1600);
}

#[test]
fn lookups_and_errors() {
    let img = image("linux");
    let (mut fs, mut dev) = open(&img);
    assert_eq!(contents(&mut fs, &mut dev, "/hello.txt"), b"hello, jfs\n");
    assert_eq!(
        contents(&mut fs, &mut dev, "a/./b//c/../c/d/e/file"),
        b"deep\n"
    );
    assert_eq!(contents(&mut fs, &mut dev, "/names/каталог/файл"), b"x\n");
    assert_eq!(
        fs.getattr(&mut dev, Path::new("/a/b/..")).unwrap().inode,
        fs.getattr(&mut dev, Path::new("/a")).unwrap().inode
    );
    assert_eq!(
        fs.getattr(&mut dev, Path::new("/..")).unwrap().inode,
        fs.getattr(&mut dev, Path::new("/")).unwrap().inode
    );
    // Case matters on the Linux flavour.
    assert!(fs.getattr(&mut dev, Path::new("/HELLO.TXT")).is_err());
    assert!(fs.getattr(&mut dev, Path::new("/missing")).is_err());
    assert!(fs.getattr(&mut dev, Path::new("/hello.txt/x")).is_err());
    assert!(fs.list(&mut dev, Path::new("/hello.txt")).is_err());
    assert!(fs.open_file_ro(&mut dev, Path::new("/a")).is_err());
    assert!(readlink(&mut fs, &mut dev, Path::new("/hello.txt")).is_err());
    assert!(fs.open_file_ro(&mut dev, Path::new("/sl_fast")).is_err());
    assert!(
        fs.list(&mut dev, Path::new("/"))
            .unwrap()
            .iter()
            .all(|e| e.name != "." && e.name != "..")
    );
    assert!(fs.remove(&mut dev, Path::new("/hello.txt")).is_err());
}

// ---------------------------------------------------------------------
// os2 and legacy flavours
// ---------------------------------------------------------------------

#[test]
fn os2_volume_is_case_insensitive() {
    let img = image("os2");
    let rows = manifest("os2");
    let (mut fs, mut dev) = open(&img);
    assert_eq!(fs.label(), "fixos2");
    assert!(fs.case_insensitive());
    check_manifest(&mut fs, &mut dev, &rows);
    assert_eq!(
        levels(&img, find_inode(&img, row(&rows, "Many").ino) + 224, true),
        [BT_INTERNAL, BT_LEAF]
    );

    // Names are listed as stored and found in any case.
    let names: Vec<String> = fs
        .list(&mut dev, Path::new("/"))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    for n in ["ReadMe.TXT", "MixedCase", "Ärger.txt", "ПРИВЕТ.txt", "Link"] {
        assert!(names.iter().any(|x| x == n), "{n} in {names:?}");
    }
    assert_eq!(contents(&mut fs, &mut dev, "/readme.txt"), b"readme\n");
    assert_eq!(contents(&mut fs, &mut dev, "/README.TXT"), b"readme\n");
    assert_eq!(
        contents(&mut fs, &mut dev, "/MIXEDCASE/inner.FILE"),
        b"inner\n"
    );
    assert_eq!(contents(&mut fs, &mut dev, "/ärger.TXT"), b"ae\n");
    assert_eq!(contents(&mut fs, &mut dev, "/привет.TXT"), b"cyr\n");
    assert_eq!(
        contents(&mut fs, &mut dev, "/many/file_123_with_mixed_case_name"),
        b"123\n"
    );
    assert_eq!(
        readlink(&mut fs, &mut dev, Path::new("/LINK")).unwrap(),
        Path::new("ReadMe.TXT")
    );
    assert!(fs.getattr(&mut dev, Path::new("/readme.tx")).is_err());
}

#[test]
fn legacy_directories_without_index() {
    let img = image("legacy");
    let rows = manifest("legacy");
    let (mut fs, mut dev) = open(&img);
    assert!(!fs.has_dir_index());
    check_manifest(&mut fs, &mut dev, &rows);
    assert_eq!(row(&rows, "inline/thirteen_char").size, 2);
    assert_eq!(
        rows.iter().filter(|r| r.path.starts_with("leaf/")).count(),
        530
    );
    let dt = |path: &str| levels(&img, find_inode(&img, row(&rows, path).ino) + 224, true);
    // Mounted without iocharset: one unit per UTF-8 byte, detected.
    for (name, body) in [
        ("Привет мир.txt", "cyr\n"),
        ("Grüße-ÄÖÜ-ß.txt", "umlaut\n"),
        ("日本語のファイル名.txt", "cjk\n"),
        ("emoji-😀", "emoji\n"),
    ] {
        assert_eq!(
            contents(&mut fs, &mut dev, &format!("/uni/{name}")),
            body.as_bytes()
        );
    }
    assert_eq!(row(&rows, &format!("uni/{}", "漢".repeat(85))).size, 0);
    // Forcing an interpretation instead of detecting it.
    let mut forced = Dev::new(&img);
    let mut ucs2 = Jfs::open_with(
        &mut forced,
        Options {
            names: NameEncoding::Ucs2,
        },
    )
    .unwrap();
    let names: Vec<String> = ucs2
        .list(&mut forced, Path::new("/uni"))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        names
            .iter()
            .any(|n| n == "GrÃ¼Ã\u{9f}e-Ã\u{84}Ã\u{96}Ã\u{9c}-Ã\u{9f}.txt"),
        "{names:?}"
    );
    let mut bytes = Jfs::open_with(
        &mut forced,
        Options {
            names: NameEncoding::Bytes,
        },
    )
    .unwrap();
    assert_eq!(
        contents(&mut bytes, &mut forced, "/uni/Привет мир.txt"),
        b"cyr\n"
    );
    assert_eq!(dt("inline"), [BT_LEAF]);
    assert_eq!(dt("leaf"), [BT_INTERNAL, BT_INTERNAL, BT_LEAF]);
    assert_eq!(fs.dir_index_end(&mut dev, "/leaf").unwrap(), 0);
    assert!(
        fs.dir_entry_by_index(&mut dev, "/leaf", 2)
            .unwrap()
            .is_none()
    );
}

// ---------------------------------------------------------------------
// Journal state, secondary metadata copies
// ---------------------------------------------------------------------

#[test]
fn log_state_is_reported_and_never_blocks_reading() {
    let (mut fs, mut dev) = open(&image("inlog_dirty"));
    assert!(fs.log_dirty());
    assert_ne!(fs.state(), 0);
    assert!(
        matches!(fs.log_location(), LogLocation::Inline { offset, len }
        if offset > 0 && len >= 1 << 20 && offset + len <= 16 << 20)
    );
    assert_eq!(
        contents(&mut fs, &mut dev, "/file"),
        b"written before the copy\n"
    );
    assert_eq!(contents(&mut fs, &mut dev, "/d/x"), b"x\n");

    let (mut fs, mut dev) = open(&image("extlog_dirty"));
    assert!(fs.log_dirty());
    assert!(matches!(fs.log_location(), LogLocation::External { uuid } if uuid != [0; 16]));
    assert_eq!(contents(&mut fs, &mut dev, "/file"), b"external log\n");
    assert_eq!(contents(&mut fs, &mut dev, "/d/y"), b"y\n");

    let (mut fs, mut dev) = open(&image("extlog"));
    assert!(!fs.log_dirty());
    assert_eq!(fs.state(), 0);
    assert_eq!(fs.label(), "fixextlog");
    assert!(matches!(fs.log_location(), LogLocation::External { .. }));
    assert_eq!(contents(&mut fs, &mut dev, "/file"), b"external log\n");
    assert_eq!(contents(&mut fs, &mut dev, "/d/y"), b"y\n");
}

#[test]
fn secondary_superblock_and_inode_table_are_used() {
    let rows = manifest("legacy");
    let mut img = fixture("jfs_legacy.img.zst");
    // Primary superblock gone.
    img[0x8000..0x9000].fill(0);
    let img = Arc::new(img);
    let (mut fs, mut dev) = open(&img);
    check_manifest(&mut fs, &mut dev, &rows);
    drop((fs, dev));

    // Primary aggregate inode table gone as well.
    let mut img = Arc::try_unwrap(img).unwrap();
    img[0xB000..0xF000].fill(0);
    let img = Arc::new(img);
    let (mut fs, mut dev) = open(&img);
    check_manifest(&mut fs, &mut dev, &rows);
    drop((fs, dev));

    // Neither superblock.
    let mut img = Arc::try_unwrap(img).unwrap();
    img[0xF000..0x10000].fill(0);
    let mut dev = Dev::new(&Arc::new(img));
    assert!(!jfs::probe(&mut dev).unwrap());
    assert!(jfs::open(&mut dev).is_err());
}

#[test]
fn foreign_and_short_data_is_not_jfs() {
    for len in [0, 1, 0x8000, 0x8003, 0x80B7, 0xF000] {
        let mut dev = Dev::new(&Arc::new(vec![0x4a; len]));
        assert!(!jfs::probe(&mut dev).unwrap(), "{len}");
        assert!(jfs::open(&mut dev).is_err());
    }
}

// ---------------------------------------------------------------------
// Hand-made variants
// ---------------------------------------------------------------------

/// Re-address a kernel-written 4 KiB-block volume in blocks of
/// `4096 >> k` bytes: every address, length and file offset the format
/// stores in blocks is multiplied by `1 << k`; nothing moves on disk.
struct Reblock {
    img: Vec<u8>,
    k: u32,
}

impl Reblock {
    fn scale_pxd(&mut self, at: usize) -> u64 {
        let (addr, len) = pxd(&self.img, at);
        put_pxd(&mut self.img, at, addr << self.k, len << self.k);
        addr
    }

    /// Extents `(file block, disk block, blocks)` of an xtree, in 4 KiB
    /// units; call before `xtree`.
    fn extents(&self, page: usize, out: &mut Vec<(u64, u64, u64)>) {
        let flag = self.img[page + 16];
        for i in 2..usize::from(le16(&self.img, page + 18)) {
            let at = page + i * 16;
            let off = (u64::from(self.img[at + 3]) << 32) | u64::from(le32(&self.img, at + 4));
            let (addr, len) = pxd(&self.img, at + 8);
            if flag & BT_INTERNAL != 0 {
                self.extents(addr as usize * 4096, out);
            } else {
                out.push((off, addr, u64::from(len)));
            }
        }
    }

    fn xtree(&mut self, page: usize, root: bool) {
        let flag = self.img[page + 16];
        for i in 2..usize::from(le16(&self.img, page + 18)) {
            let at = page + i * 16;
            let off = ((u64::from(self.img[at + 3]) << 32) | u64::from(le32(&self.img, at + 4)))
                << self.k;
            self.img[at + 3] = (off >> 32) as u8;
            put32(&mut self.img, at + 4, off as u32);
            let child = self.scale_pxd(at + 8);
            if flag & BT_INTERNAL != 0 {
                self.xtree(child as usize * 4096, false);
            }
        }
        if !root {
            self.scale_pxd(page + 24);
        }
    }

    fn dtree(&mut self, page: usize, root: bool) {
        if self.img[page + 16] & BT_INTERNAL != 0 {
            let stbl = if root {
                page + 24
            } else {
                page + usize::from(self.img[page + 21]) * 32
            };
            for i in 0..usize::from(self.img[page + 17]) {
                let slot = page + usize::from(self.img[stbl + i]) * 32;
                let child = self.scale_pxd(slot);
                self.dtree(child as usize * 4096, false);
            }
        }
        if !root {
            self.scale_pxd(page + 24);
        }
    }

    /// Scale the page address of one directory index table slot.
    fn index_slot(&mut self, at: usize) {
        let addr =
            ((u64::from(self.img[at + 3]) << 32) | u64::from(le32(&self.img, at + 4))) << self.k;
        if self.img[at + 1] == 1 {
            self.img[at + 3] = (addr >> 32) as u8;
            put32(&mut self.img, at + 4, addr as u32);
        }
    }

    fn inode(&mut self, at: usize) {
        let nblocks = le64(&self.img, at + 32) << self.k;
        put64(&mut self.img, at + 32, nblocks);
        self.scale_pxd(at + 16);
        if self.img[at + 104] & 0x20 != 0 {
            self.scale_pxd(at + 112);
        }
        let size = le64(&self.img, at + 24);
        match le32(&self.img, at + 52) & 0o170000 {
            0o040000 => {
                self.dtree(at + 224, true);
                let next = le32(&self.img, at + 120) as usize;
                if next <= 14 {
                    for i in 0..next.saturating_sub(2) {
                        self.index_slot(at + 128 + i * 8);
                    }
                } else {
                    let mut ext = Vec::new();
                    self.extents(at + 128, &mut ext);
                    for i in 0..next - 2 {
                        let (page, within) = (i * 8 / 4096, i * 8 % 4096);
                        let &(_, addr, _) = ext
                            .iter()
                            .find(|&&(off, _, len)| (off..off + len).contains(&(page as u64)))
                            .unwrap();
                        let off = ext.iter().find(|e| e.1 == addr).unwrap().0;
                        self.index_slot((addr + page as u64 - off) as usize * 4096 + within);
                    }
                    self.xtree(at + 128, true);
                }
            }
            0o100000 if self.img[at + 240] & 0x80 != 0 => self.xtree(at + 224, true),
            0o120000 if size >= 256 => self.xtree(at + 224, true),
            _ => {}
        }
    }

    fn run(img: Vec<u8>, k: u32) -> Vec<u8> {
        let mut r = Reblock { img, k };
        let ait2 = pxd(&r.img, 0x8000 + 48).0 as usize * 4096;
        for sb in [0x8000, 0xF000] {
            assert_eq!(le32(&r.img, sb + 16), 4096);
            put32(&mut r.img, sb + 16, 4096 >> k);
            let l2 = le16(&r.img, sb + 20) - k as u16;
            r.img[sb + 20..sb + 22].copy_from_slice(&l2.to_le_bytes());
            r.img[sb + 22..sb + 24].copy_from_slice(&(l2 - 9).to_le_bytes());
            for p in [48, 56, 72, 80] {
                r.scale_pxd(sb + p);
            }
        }
        // Fileset inode map (read through the primary table) and the
        // inodes it addresses.
        let mut imap = Vec::new();
        r.extents(0xB000 + 16 * 512 + 224, &mut imap);
        let pages = le64(&r.img, 0xB000 + 16 * 512 + 24) / 4096;
        let disk = |page: u64| {
            let &(off, addr, _) = imap
                .iter()
                .find(|&&(off, _, len)| (off..off + len).contains(&page))
                .unwrap();
            (addr + page - off) as usize * 4096
        };
        let ctl = disk(0);
        let v = le32(&r.img, ctl + 16) << k;
        put32(&mut r.img, ctl + 16, v);
        let v = le32(&r.img, ctl + 20) + k;
        put32(&mut r.img, ctl + 20, v);
        for page in 1..pages {
            let iag = disk(page);
            for ext in 0..128 {
                let at = iag + 3072 + ext * 8;
                let (addr, len) = pxd(&r.img, at);
                if len == 0 {
                    continue;
                }
                for i in 0..32 {
                    let ino = addr as usize * 4096 + i * 512;
                    if le32(&r.img, ino + 4) == 16 && le32(&r.img, ino + 40) != 0 {
                        r.inode(ino);
                    }
                }
                r.scale_pxd(at);
            }
        }
        // Block map control page, then the aggregate inodes of both
        // tables (their trees are roots only on these small volumes).
        let mut bmap = Vec::new();
        r.extents(0xB000 + 2 * 512 + 224, &mut bmap);
        let ctl = bmap[0].1 as usize * 4096;
        for o in [0, 8] {
            let v = le64(&r.img, ctl + o) << k;
            put64(&mut r.img, ctl + o, v);
        }
        for table in [0xB000, ait2] {
            for n in [2, 16] {
                let at = table + n * 512;
                assert_eq!(r.img[at + 224 + 16] & BT_LEAF, BT_LEAF);
                r.xtree(at + 224, true);
            }
        }
        r.img
    }
}

#[test]
fn smaller_block_sizes() {
    for (name, k) in [("linux", 3), ("legacy", 2), ("os2", 1), ("legacy", 3)] {
        let rows = manifest(name);
        let img = Arc::new(Reblock::run(fixture(&format!("jfs_{name}.img.zst")), k));
        let (mut fs, mut dev) = open(&img);
        assert_eq!(fs.block_size(), 4096 >> k, "{name}");
        check_manifest(&mut fs, &mut dev, &rows);
        let st = fs.statfs(&mut dev).unwrap();
        assert_eq!(st.block_size, 4096 >> k);
        assert!(st.blocks_free > 0 && st.blocks_free < st.blocks);
        assert!(st.blocks * u64::from(st.block_size) <= img.len() as u64);
        if name == "linux" {
            // The index table addresses were re-addressed too.
            let end = fs.dir_index_end(&mut dev, "/dir_big").unwrap();
            let found = (2..end)
                .filter(|&i| {
                    fs.dir_entry_by_index(&mut dev, "/dir_big", i)
                        .unwrap()
                        .is_some()
                })
                .count();
            assert_eq!(found, 1600 - 124 + 40 + 1);
        }
        drop((fs, dev));
        // And the secondary inode table still works after the rewrite.
        let mut img = Arc::try_unwrap(img).unwrap();
        img[0xB000..0xF000].fill(0);
        let img = Arc::new(img);
        let (mut fs, mut dev) = open(&img);
        assert_eq!(
            fs.list(&mut dev, Path::new("/")).unwrap().len(),
            rows.iter()
                .filter(|r| !r.path.is_empty() && !r.path.contains('/'))
                .count()
        );
    }
}

#[test]
fn inline_file_data() {
    let rows = manifest("legacy");
    let mut img = fixture("jfs_legacy.img.zst");
    let ino = find_inode(&img, row(&rows, "small").ino);
    // Replace the xtree root by an in-inode data descriptor.
    img[ino + 224..ino + 512].fill(0);
    img[ino + 240] = 0x40;
    let body: Vec<u8> = (0..=255).collect();
    img[ino + 256..ino + 512].copy_from_slice(&body);
    for size in [0usize, 6, 128, 256] {
        put64(&mut img, ino + 24, size as u64);
        let shared = Arc::new(img);
        let (mut fs, mut dev) = open(&shared);
        assert_eq!(contents(&mut fs, &mut dev, "/small"), &body[..size]);
        if size > 4 {
            let mut r = fs.open_file_ro(&mut dev, Path::new("/small")).unwrap();
            r.seek(SeekFrom::End(-3)).unwrap();
            let mut tail = Vec::new();
            r.read_to_end(&mut tail).unwrap();
            assert_eq!(tail, &body[size - 3..size]);
        }
        drop((fs, dev));
        img = Arc::try_unwrap(shared).unwrap();
    }
    // More than the inode can hold.
    put64(&mut img, ino + 24, 257);
    let (mut fs, mut dev) = open(&Arc::new(img));
    assert!(fs.open_file_ro(&mut dev, Path::new("/small")).is_err());
}

#[test]
fn addresses_above_32_bits() {
    let rows = manifest("legacy");
    let mut img = fixture("jfs_legacy.img.zst");
    let ino = find_inode(&img, row(&rows, "small").ino);
    // Move the file's only extent to block 0x12_3456_7890.
    let xad = ino + 224 + 32;
    let (old, len) = pxd(&img, xad + 8);
    assert_eq!(len, 1);
    let high = 0x12_3456_7890u64;
    put_pxd(&mut img, xad + 8, high, 1);
    let mut block = img[old as usize * 4096..][..4096].to_vec();
    img[old as usize * 4096..][..4096].fill(0xEE);
    block[..6].copy_from_slice(b"HIGH!\n");
    let mut dev = Dev::new(&Arc::new(img));
    dev.high = Some((high * 4096, block));
    let mut fs = jfs::open(&mut dev).unwrap();
    assert_eq!(contents(&mut fs, &mut dev, "/small"), b"HIGH!\n");
    // Without the far block the address is out of range, not wrapped.
    dev.high = None;
    let mut r = fs.open_file_ro(&mut dev, Path::new("/small")).unwrap();
    assert!(r.read(&mut [0; 6]).is_err());
}

// ---------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------

fn walk(fs: &mut Jfs, dev: &mut Dev, dir: &str, depth: u32, budget: &mut u32) {
    let Ok(entries) = fs.list(dev, Path::new(dir)) else {
        return;
    };
    for e in entries {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let path = format!("{dir}/{}", e.name);
        let p = Path::new(&path);
        let _ = fs.getattr(dev, p);
        let _ = fs.list_xattrs(dev, p);
        match e.kind {
            EntryKind::Dir if depth < 4 => walk(fs, dev, &path, depth + 1, budget),
            EntryKind::Symlink => {
                let _ = readlink(fs, dev, p);
            }
            EntryKind::Regular => {
                if let Ok(mut r) = fs.open_file_ro(dev, p) {
                    let mut buf = vec![0; 8192];
                    let _ = r.read(&mut buf);
                    let _ = r.seek(SeekFrom::End(-5000));
                    let _ = r.read(&mut buf);
                }
            }
            _ => {}
        }
    }
}

/// Open and read around; any `Err` is fine, a panic or hang is not.
fn exercise(mut dev: Dev, extra: &[&str]) {
    let _ = jfs::probe(&mut dev);
    let Ok(mut fs) = jfs::open(&mut dev) else {
        return;
    };
    let _ = fs.statfs(&mut dev);
    let mut budget = 60;
    walk(&mut fs, &mut dev, "", 0, &mut budget);
    for path in extra {
        let p = Path::new(path);
        let _ = fs.getattr(&mut dev, p);
        let _ = fs.list_xattrs(&mut dev, p);
        let _ = readlink(&mut fs, &mut dev, p);
        if let Ok(entries) = fs.list(&mut dev, p) {
            assert!(entries.len() < 100_000);
        }
        if let Ok(end) = fs.dir_index_end(&mut dev, path) {
            for i in (2..end.min(4000)).step_by(37) {
                let _ = fs.dir_entry_by_index(&mut dev, path, i);
            }
        }
        if let Ok(mut r) = fs.open_file_ro(&mut dev, p) {
            let mut buf = vec![0; 20_000];
            for pos in [0, 4096 * 700, 4096 * 5001, 39_990_000] {
                let _ = r.seek(SeekFrom::Start(pos));
                let _ = r.read(&mut buf);
            }
        }
    }
}

const LINUX_PATHS: &[&str] = &[
    "/dir_big",
    "/dir_leaf",
    "/dir_big/e0777",
    "/frag_deep",
    "/frag_leaf",
    "/xa_extent",
    "/xa_frag",
    "/sl_long",
    "/names",
];
const LEGACY_PATHS: &[&str] = &["/leaf", "/leaf/n250", "/inline/x", "/link"];

#[test]
fn truncated_images_never_panic() {
    for (name, paths) in [("linux", LINUX_PATHS), ("legacy", LEGACY_PATHS)] {
        let img = image(name);
        let total = img.len() as u64;
        let mut cuts: Vec<u64> = (0..0x12000).step_by(509).collect();
        cuts.extend((0..200).map(|i| total / 200 * i + 123));
        cuts.extend([total - 1, total - 4096, total - 4097]);
        for len in cuts {
            let mut dev = Dev::new(&img);
            dev.len = len;
            exercise(dev, paths);
        }
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    for (name, paths) in [("linux", LINUX_PATHS), ("legacy", LEGACY_PATHS)] {
        let img = image(name);
        let log = match open(&img).0.log_location() {
            LogLocation::Inline { offset, len } => offset..offset + len,
            LogLocation::External { .. } => 0..0,
        };
        // Blocks that hold metadata: non-zero, outside the journal, and
        // not the repeating pattern of the file bodies.
        let blocks: Vec<u64> = (0x8000..img.len() as u64)
            .step_by(4096)
            .filter(|&o| {
                let b = &img[o as usize..o as usize + 4096];
                !log.contains(&o) && b.iter().any(|&x| x != 0) && b[..8] != b[8..16]
            })
            .collect();
        assert!(blocks.len() > 20, "{name}: {}", blocks.len());
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed >> 33
        };
        // Page headers (flags, counts, self address) and the start of
        // inodes every third time, random bytes of the block otherwise.
        const HEADER: [u64; 8] = [16, 17, 18, 20, 21, 24, 27, 28];
        for i in 0..900usize {
            let block = blocks[next() as usize % blocks.len()];
            let pos = if i % 3 == 0 {
                HEADER[next() as usize % HEADER.len()]
            } else {
                next() % 4096
            };
            let old = img[(block + pos) as usize];
            let value = [old ^ 0xFF, old ^ 0x01, old.wrapping_add(0x40)][i % 3];
            let mut dev = Dev::new(&img);
            dev.patches.push((block + pos, value));
            exercise(dev, paths);
        }
    }
    // A tiny volume, every byte of both superblocks, of the block map and
    // fileset inodes in both tables, of the root's inode extent, and a
    // stride through everything else that is not zero.
    let img = image("inlog_dirty");
    let root = find_inode(&img, 2) as u64;
    let ait2 = u64::from(le32(&img, 0x8000 + 52)) * 4096;
    let mut positions: Vec<u64> = (0x8000..0x80B8)
        .chain(0xF000..0xF0B8)
        .chain(0xB400..0xB600)
        .chain(0xD000..0xD200)
        .chain(ait2 + 0x2000..ait2 + 0x2200)
        .chain(root..root + 1024)
        .collect();
    positions.extend(
        (0x8000..img.len() as u64)
            .step_by(61)
            .filter(|&p| img[p as usize] != 0),
    );
    for pos in positions {
        let old = img[pos as usize];
        for value in [0x00, 0xFF, old ^ 0x04] {
            let mut dev = Dev::new(&img);
            dev.patches.push((pos, value));
            exercise(dev, &["/file", "/d", "/d/x"]);
        }
    }
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let packed = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/jfs_legacy.img.zst"
    ))
    .unwrap();
    let img =
        fstool::compression::decompress(fstool::compression::Algo::Zstd, &packed, 1 << 30).unwrap();
    let mut dev = fstool::block::MemoryBackend::from_bytes(img);
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Jfs);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "jfs");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
