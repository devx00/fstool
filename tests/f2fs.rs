#![cfg(all(feature = "f2fs", feature = "zstd", feature = "lzo", feature = "lz4"))]
//! F2FS read support against images made by the reference implementations.
//!
//! Every fixture is produced by `tests/f2fs_fixtures.sh`, run inside a
//! privileged Linux container (never on the host):
//!
//! ```text
//! docker run --rm -i --privileged -v /lib/modules:/lib/modules:ro IMAGE \
//!     sh -s < tests/f2fs_fixtures.sh > f2fs_fixtures.tar
//! ```
//!
//! Tool versions (IMAGE = ubuntu:24.04, aarch64):
//! - kernel 6.8.0-100-generic, `f2fs.ko` from
//!   linux-modules-extra-6.8.0-100-generic, 4 KiB pages;
//! - `mkfs.f2fs` / `fsck.f2fs` 1.16.0 (2023-04-11) from Ubuntu's f2fs-tools;
//! - `sload.f2fs` from f2fs-tools v1.16.0 built from git.kernel.org with
//!   liblzo2 + liblz4 (Ubuntu's build stores files uncompressed);
//! - `fscryptctl` v1.2.0; `zstd -19` for the committed `.img.zst`.
//!
//! Fixtures (all formatted with `mkfs.f2fs -O extra_attr,...`; see the
//! script for the exact commands):
//! - `f2fs_sload_{lzo,lz4}.img.zst`: `mkfs.f2fs -O
//!   extra_attr,inode_checksum,compression,encrypt,casefold -C utf8` +
//!   `sload.f2fs -c -a lzo -L 2` / `-a lz4 -L 3 -r`. sload 1.16.0 has no
//!   zstd or lzo-rle; those codecs come from the kernel image.
//! - `f2fs_kernel.img.zst`: `mkfs.f2fs -O extra_attr,inode_checksum,
//!   inode_crtime,flexible_inline_xattr,compression,encrypt,casefold`,
//!   then written through a loop mount: plain files, a sparse file
//!   reaching every node-tree level, special files, xattrs + ACLs, a
//!   casefolded directory, and compressed files for lzo, lz4, lz4hc
//!   (`compress_algorithm=lz4:9`), zstd and lzo-rle at cluster sizes
//!   log 2..8, with and without `compress_chksum`, with a raw cluster, a
//!   rewritten cluster and released blocks.
//! - `f2fs_enc.img.zst`: kernel-written fscrypt trees, v2 via
//!   `fscryptctl add_key` / `set_policy` and the other policies via the
//!   same ioctls; `f2fs_enc_expect.txt` holds `stat` with the keys
//!   loaded and the kernel's no-key listing without them.
//! - `f2fs_multidev_{0,1}.img.zst`: `mkfs.f2fs -c /dev/loopB /dev/loopA`,
//!   filled through a mount until data lands on the second device.
//!
//! Nothing here is hand-crafted; the robustness tests mutate these
//! images.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use fstool::block::{BlockDevice, MemoryBackend};
use fstool::compression::{Algo, decompress};
use fstool::fs::f2fs::constants::COMPRESS_ADDR;
use fstool::fs::f2fs::file::logical_to_physical;
use fstool::fs::f2fs::{F2fs, MasterKey, OpenOptions, PolicyKey};
use fstool::fs::{EntryKind, Filesystem};

// ---------------------------------------------------------------------
// Fixture loading
// ---------------------------------------------------------------------

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn image(name: &str) -> Vec<u8> {
    decompress(Algo::Zstd, &fixture(name), 128 << 20).expect("fixture decompresses")
}

/// Each image, decompressed once.
fn cached(name: &'static str) -> Arc<Vec<u8>> {
    static CACHE: Mutex<BTreeMap<&'static str, Arc<Vec<u8>>>> = Mutex::new(BTreeMap::new());
    let mut map = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(name)
        .or_insert_with(|| Arc::new(image(name)))
        .clone()
}

fn mem(name: &'static str) -> MemoryBackend {
    MemoryBackend::from_bytes(cached(name).to_vec())
}

// ---------------------------------------------------------------------
// Content generators (mirrors of gen.py in tests/f2fs_fixtures.sh)
// ---------------------------------------------------------------------

fn text(seed: u32, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 64);
    let mut i = 0;
    while out.len() < n {
        out.extend_from_slice(
            format!("{i:08}:{seed}:the quick brown fox jumps over the lazy dog\n").as_bytes(),
        );
        i += 1;
    }
    out.truncate(n);
    out
}

fn noise(seed: u32, n: usize) -> Vec<u8> {
    let mut x = ((seed as u64 * 2654435761 + 1) & 0xFFFF_FFFF) as u32;
    let mut out = Vec::with_capacity(n + 4);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(n);
    out
}

fn blocky(seed: u32, n: usize) -> Vec<u8> {
    let fill: Vec<u8> = (0..4088u32).map(|j| ((j * 7 + seed) % 251) as u8).collect();
    let mut out = Vec::with_capacity(n + 4096);
    let mut k = 0;
    while out.len() < n {
        out.extend_from_slice(format!("{k:08}").as_bytes());
        out.extend_from_slice(&fill);
        k += 1;
    }
    out.truncate(n);
    out
}

fn zeroy(seed: u32, n: usize) -> Vec<u8> {
    let mut b = blocky(seed, n);
    for k in 0..n.div_ceil(4096) {
        let s = k * 4096;
        let (lo, hi) = if k % 3 == 1 {
            (s + 8, s + 4096)
        } else {
            (s + 1000, s + 3000)
        };
        let hi = hi.min(n);
        if lo < hi {
            b[lo..hi].fill(0);
        }
    }
    b
}

fn chunky(seed: u32, n: usize) -> Vec<u8> {
    let body = text(seed, 65536 - 8);
    let mut out = Vec::with_capacity(n + 65536);
    let mut k = 0u64;
    while out.len() < n {
        out.extend_from_slice(&k.to_le_bytes());
        out.extend_from_slice(&body);
        k += 1;
    }
    out.truncate(n);
    out
}

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

fn read_all(fs: &mut F2fs, dev: &mut dyn BlockDevice, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap_or_else(|e| panic!("open {path}: {e}"))
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("read {path}: {e}"));
    out
}

fn names(fs: &mut F2fs, dev: &mut dyn BlockDevice, path: &str) -> BTreeSet<String> {
    fs.list_path(dev, path)
        .unwrap_or_else(|e| panic!("list {path}: {e}"))
        .into_iter()
        .map(|e| e.name)
        .collect()
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// First mismatch between two buffers, for readable failures on big files.
fn assert_same(got: &[u8], want: &[u8], what: &str) {
    assert_eq!(got.len(), want.len(), "{what}: length");
    if let Some(i) = got.iter().zip(want).position(|(a, b)| a != b) {
        panic!(
            "{what}: first difference at byte {i} (block {}, offset {})",
            i / 4096,
            i % 4096
        );
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

/// `stat|rel|mode(octal)|uid|gid|nlink|size|mtime|major|minor|ino|blocks`
/// lines of an expectation file, checked against `attrs`.
fn check_stat_lines(fs: &mut F2fs, dev: &mut dyn BlockDevice, expect: &str) -> usize {
    let mut checked = 0;
    for line in expect.lines().filter(|l| l.starts_with("stat|")) {
        let f: Vec<&str> = line.split('|').collect();
        let path = format!("/{}", f[1]);
        let mode = u32::from_str_radix(f[2], 8).unwrap();
        let num = |i: usize| f[i].parse::<u64>().unwrap();
        let a = fs
            .attrs(dev, &path)
            .unwrap_or_else(|e| panic!("attrs {path}: {e}"));
        let kind = match mode & 0o170000 {
            0o100000 => EntryKind::Regular,
            0o040000 => EntryKind::Dir,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            other => panic!("mode {other:o}"),
        };
        assert_eq!(a.kind, kind, "{path} kind");
        assert_eq!(a.mode as u32, mode & 0o7777, "{path} mode");
        assert_eq!(a.uid as u64, num(3), "{path} uid");
        assert_eq!(a.gid as u64, num(4), "{path} gid");
        assert_eq!(a.nlink as u64, num(5), "{path} nlink");
        assert_eq!(a.size, num(6), "{path} size");
        assert_eq!(a.mtime as u64, num(7), "{path} mtime");
        let (major, minor) = (num(8) as u32, num(9) as u32);
        // The inode stores old_encode_dev() when both numbers fit a
        // byte, new_encode_dev() otherwise.
        let rdev = if major < 256 && minor < 256 {
            (major << 8) | minor
        } else {
            (minor & 0xFF) | (major << 8) | ((minor & !0xFF) << 12)
        };
        assert_eq!(a.rdev, rdev, "{path} rdev");
        assert_eq!(a.inode as u64, num(10), "{path} ino");
        assert_eq!(a.blocks, num(11), "{path} blocks");
        checked += 1;
    }
    checked
}

/// The inode at `path`, plus whether its first cluster is compressed.
fn compress_info(
    fs: &mut F2fs,
    dev: &mut dyn BlockDevice,
    path: &str,
) -> (fstool::fs::f2fs::inode::F2fsInode, bool) {
    let ino = fs.resolve_path(dev, path).unwrap();
    let (_, inode) = fs.read_inode(dev, ino).unwrap();
    let first = logical_to_physical(dev, fs.superblock(), fs.checkpoint(), &inode, 0).unwrap();
    (inode, first == COMPRESS_ADDR)
}

// ---------------------------------------------------------------------
// f2fs-tools images (mkfs.f2fs + sload.f2fs -c)
// ---------------------------------------------------------------------

fn check_sload(name: &'static str, algorithm: u8, log_cluster: u8, released: bool) {
    let mut dev = mem(name);
    assert!(fstool::fs::f2fs::probe(&mut dev).unwrap());
    let mut fs = F2fs::open(&mut dev).unwrap();
    let long = "n".repeat(255);
    assert_eq!(
        names(&mut fs, &mut dev, "/"),
        set(&[
            "hello.txt",
            "blocky.bin",
            "text.bin",
            "noise.bin",
            "tail.bin",
            "sub",
            "many",
            "link",
            &long
        ])
    );
    assert_eq!(read_all(&mut fs, &mut dev, "/hello.txt"), b"hello, f2fs\n");
    assert_same(
        &read_all(&mut fs, &mut dev, "/blocky.bin"),
        &blocky(11, 300000),
        "blocky.bin",
    );
    assert_same(
        &read_all(&mut fs, &mut dev, "/text.bin"),
        &text(12, 70000),
        "text.bin",
    );
    assert_same(
        &read_all(&mut fs, &mut dev, "/noise.bin"),
        &noise(13, 20000),
        "noise.bin",
    );
    assert_same(
        &read_all(&mut fs, &mut dev, "/tail.bin"),
        &blocky(14, 4096 * 9 + 123),
        "tail.bin",
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/sub/deep/leaf.txt"),
        text(15, 5000)
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, &format!("/{long}")),
        b"long name\n"
    );
    assert_eq!(fs.read_symlink(&mut dev, "/link").unwrap(), "hello.txt");
    assert_eq!(
        fs.read_symlink(&mut dev, "/sub/uplink").unwrap(),
        "sub/deep/leaf.txt"
    );
    let many = names(&mut fs, &mut dev, "/many");
    assert_eq!(many.len(), 40);
    for i in 0..40 {
        assert_eq!(
            read_all(&mut fs, &mut dev, &format!("/many/entry_{i:03}")),
            format!("{i}\n").as_bytes()
        );
    }
    assert_eq!(fs.attrs(&mut dev, "/blocky.bin").unwrap().size, 300000);
    assert_eq!(fs.attrs(&mut dev, "/sub").unwrap().kind, EntryKind::Dir);

    // The files really are compressed with the requested codec.
    let (inode, compressed) = compress_info(&mut fs, &mut dev, "/blocky.bin");
    assert!(compressed, "blocky.bin's first cluster is compressed");
    assert_eq!(inode.compress_algorithm, algorithm);
    assert_eq!(inode.log_cluster_size, log_cluster);
    assert_eq!(inode.inline_flags & 0x80 != 0, released);
    // Incompressible data stays as plain blocks inside a compressed file.
    let (_, compressed) = compress_info(&mut fs, &mut dev, "/noise.bin");
    assert!(!compressed);

    // Random access.
    let want = blocky(11, 300000);
    let mut r = fs.open_file_seekable(&mut dev, "/blocky.bin").unwrap();
    for off in [299_990u64, 0, 4095, 16384, 123_457, 65536 - 1] {
        let mut buf = [0u8; 300];
        r.seek(SeekFrom::Start(off)).unwrap();
        let n = r.read(&mut buf).unwrap();
        assert!(n > 0);
        assert_eq!(buf[..n], want[off as usize..off as usize + n], "at {off}");
    }
}

#[test]
fn sload_lzo_image() {
    check_sload("f2fs_sload_lzo.img.zst", 0, 2, false);
}

#[test]
fn sload_lz4_released_image() {
    check_sload("f2fs_sload_lz4.img.zst", 1, 3, true);
}

// ---------------------------------------------------------------------
// Kernel-written plain image
// ---------------------------------------------------------------------

const KERNEL: &str = "f2fs_kernel.img.zst";

fn kernel_expect() -> String {
    String::from_utf8(fixture("f2fs_kernel_expect.txt")).unwrap()
}

#[test]
fn kernel_plain_tree() {
    let mut dev = mem(KERNEL);
    let mut fs = F2fs::open(&mut dev).unwrap();
    assert_eq!(fs.volume_name(), "kernel");
    assert_eq!(
        names(&mut fs, &mut dev, "/"),
        set(&["plain", "cf", "comp", "flex"])
    );
    let long = "n".repeat(255);
    assert_eq!(
        names(&mut fs, &mut dev, "/plain"),
        set(&[
            "hello.txt",
            "empty",
            "direct.bin",
            "sparse.bin",
            "link",
            "longlink",
            "hard",
            "fifo",
            "chr",
            "blk",
            "sock",
            "owned",
            &long,
            "xattr.txt",
            "many"
        ])
    );
    // Entry kinds come from the dentries.
    let kinds: BTreeMap<String, EntryKind> = fs
        .list_path(&mut dev, "/plain")
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.kind))
        .collect();
    assert_eq!(kinds["fifo"], EntryKind::Fifo);
    assert_eq!(kinds["chr"], EntryKind::Char);
    assert_eq!(kinds["blk"], EntryKind::Block);
    assert_eq!(kinds["sock"], EntryKind::Socket);
    assert_eq!(kinds["link"], EntryKind::Symlink);
    assert_eq!(kinds["many"], EntryKind::Dir);

    assert_eq!(
        read_all(&mut fs, &mut dev, "/plain/hello.txt"),
        b"hello, f2fs\n"
    );
    assert_eq!(read_all(&mut fs, &mut dev, "/plain/hard"), b"hello, f2fs\n");
    assert_eq!(
        fs.resolve_path(&mut dev, "/plain/hard").unwrap(),
        fs.resolve_path(&mut dev, "/plain/hello.txt").unwrap()
    );
    assert!(read_all(&mut fs, &mut dev, "/plain/empty").is_empty());
    assert_same(
        &read_all(&mut fs, &mut dev, "/plain/direct.bin"),
        &text(2, 100000),
        "direct.bin",
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, &format!("/plain/{long}")),
        b"long name\n"
    );
    assert_eq!(
        fs.read_symlink(&mut dev, "/plain/link").unwrap(),
        "hello.txt"
    );
    assert_eq!(
        fs.read_symlink(&mut dev, "/plain/longlink").unwrap(),
        format!("{}end", "t/".repeat(1900))
    );
    assert!(fs.read_symlink(&mut dev, "/plain/hello.txt").is_err());
    assert!(fs.open_file_reader(&mut dev, "/plain/many").is_err());
    assert!(fs.open_file_reader(&mut dev, "/plain/absent").is_err());

    // A 400-entry directory: multi-level hash tables; every name resolves.
    let many = fs.list_path(&mut dev, "/plain/many").unwrap();
    assert_eq!(many.len(), 400);
    for e in &many {
        assert_eq!(
            fs.resolve_path(&mut dev, &format!("/plain/many/{}", e.name))
                .unwrap(),
            e.inode
        );
    }
    assert!(fs.resolve_path(&mut dev, "/plain/many/file_0400").is_err());

    // stat, device numbers, link counts, st_blocks.
    assert_eq!(check_stat_lines(&mut fs, &mut dev, &kernel_expect()), 26);
}

/// A 9 GiB sparse file with 8 KiB of data behind each level of the node
/// tree: in-inode addresses, a direct node, both indirect trees and the
/// double-indirect tree.
#[test]
fn kernel_sparse_file_crosses_every_tree_level() {
    let mut dev = mem(KERNEL);
    let mut fs = F2fs::open(&mut dev).unwrap();
    let mut r = fs
        .open_file_seekable(&mut dev, "/plain/sparse.bin")
        .unwrap();
    let size = (9000u64 << 20) + (1 << 20);
    assert_eq!(r.file_len(), size);
    let offsets = [0u64, 5 << 20, 20 << 20, 4300 << 20, 9000 << 20];
    for (i, &off) in offsets.iter().enumerate() {
        let mut buf = vec![0u8; 8192];
        r.seek(SeekFrom::Start(off)).unwrap();
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf, text(20 + i as u32, 8192), "data at {off}");
        // The hole right after the data.
        let mut hole = vec![0xAAu8; 12288];
        r.read_exact(&mut hole).unwrap();
        assert!(hole.iter().all(|&b| b == 0), "hole after {off}");
    }
    // Holes far from any data, and the end of the file.
    for off in [1u64 << 30, 6000 << 20, 8999 << 20] {
        let mut hole = vec![0xAAu8; 5000];
        r.seek(SeekFrom::Start(off + 77)).unwrap();
        r.read_exact(&mut hole).unwrap();
        assert!(hole.iter().all(|&b| b == 0), "hole at {off}");
    }
    r.seek(SeekFrom::End(-10)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, [0u8; 10]);
    assert_eq!(r.seek(SeekFrom::End(0)).unwrap(), size);
    assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 0);
}

#[test]
fn kernel_xattrs_acls_statfs() {
    let mut dev = mem(KERNEL);
    let mut fs = F2fs::open(&mut dev).unwrap();
    let expect = kernel_expect();
    let mut want: BTreeMap<&str, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    for line in expect.lines().filter(|l| l.starts_with("xattr|")) {
        let f: Vec<&str> = line.split('|').collect();
        want.entry(f[1])
            .or_default()
            .insert(f[2].to_string(), unhex(f[3]));
    }
    assert_eq!(want.len(), 4, "four paths carry xattrs");
    for path in [
        "plain/xattr.txt",
        "plain/many",
        "plain/hello.txt",
        "flex/small.txt",
        "flex/noxattr.bin",
    ] {
        let got: BTreeMap<String, Vec<u8>> = fs
            .xattrs(&mut dev, &format!("/{path}"))
            .unwrap()
            .into_iter()
            .map(|x| (x.name, x.value))
            .collect();
        let want = want.get(path).cloned().unwrap_or_default();
        assert_eq!(
            got.keys().collect::<Vec<_>>(),
            want.keys().collect::<Vec<_>>(),
            "{path}"
        );
        for (k, v) in &want {
            assert_eq!(hex(&got[k]), hex(v), "{path} {k}");
        }
    }
    // The 3000-byte value does not fit the inode: it lives in the xattr
    // node.
    let x = fs.xattrs(&mut dev, "/plain/xattr.txt").unwrap();
    let big = x.iter().find(|x| x.name == "user.big").unwrap();
    assert_eq!(big.value, noise(31, 3000));
    // Through the trait as well.
    let via_trait =
        Filesystem::list_xattrs(&mut fs, &mut dev, Path::new("/plain/xattr.txt")).unwrap();
    assert_eq!(via_trait.len(), x.len());

    let line = expect.lines().find(|l| l.starts_with("statfs|")).unwrap();
    let f: Vec<u64> = line
        .split('|')
        .skip(1)
        .map(|v| v.parse().unwrap())
        .collect();
    let s = Filesystem::statfs(&mut fs, &mut dev).unwrap();
    assert_eq!(s.block_size as u64, f[0]);
    assert_eq!(s.blocks, f[1]);
    assert_eq!(s.blocks_free, f[2]);
    assert_eq!(s.blocks_avail, f[3]);
    assert_eq!(s.inodes, f[4]);
    assert_eq!(s.inodes_free, f[5]);
    assert_eq!(s.name_max as u64, f[6]);
}

/// Inodes whose address array is carved up differently from the default
/// (`flexible_inline_xattr`): a 120-slot inline xattr area, and none.
/// Each file is longer than its inode's own addresses, so a wrong
/// address count would misplace everything past them.
#[test]
fn kernel_inode_layouts() {
    let mut dev = mem(KERNEL);
    let mut fs = F2fs::open(&mut dev).unwrap();
    let inode = |fs: &mut F2fs, dev: &mut MemoryBackend, path: &str| {
        let ino = fs.resolve_path(dev, path).unwrap();
        fs.read_inode(dev, ino).unwrap().1
    };
    // Default layout: extra attributes + 50 inline xattr slots.
    let i = inode(&mut fs, &mut dev, "/plain/direct.bin");
    assert!(i.extra_isize >= 24);
    assert_eq!(i.inline_xattr_addrs, 50);
    assert_eq!(i.addrs_per_inode(), 923 - i.extra_isize as usize / 4 - 50);

    let i = inode(&mut fs, &mut dev, "/flex/wide.bin");
    assert_eq!(i.inline_xattr_addrs, 120);
    assert!(i.addrs_per_inode() < 800);
    assert_same(
        &read_all(&mut fs, &mut dev, "/flex/wide.bin"),
        &blocky(52, 4096 * 800 + 17),
        "wide.bin",
    );

    let i = inode(&mut fs, &mut dev, "/flex/noxattr.bin");
    assert_eq!(i.inline_xattr_addrs, 0);
    assert!(!i.has_inline_xattr());
    assert!(i.addrs_per_inode() < 920);
    assert_same(
        &read_all(&mut fs, &mut dev, "/flex/noxattr.bin"),
        &blocky(54, 4096 * 920 + 1),
        "noxattr.bin",
    );

    // Inline data and inline dentries shrink with the wider xattr area.
    let i = inode(&mut fs, &mut dev, "/flex/small.txt");
    assert!(i.is_inline_data());
    assert_eq!(
        read_all(&mut fs, &mut dev, "/flex/small.txt"),
        b"inline data next to a wide xattr area\n"
    );
    let i = inode(&mut fs, &mut dev, "/flex/dir");
    assert!(i.is_inline_dentry());
    assert!(i.inline_dentry_layout().nr < 182);
    let entries = names(&mut fs, &mut dev, "/flex/dir");
    assert_eq!(entries.len(), 30);
    assert!(entries.contains("e_00") && entries.contains("e_29"));
    assert!(fs.resolve_path(&mut dev, "/flex/dir/e_17").is_ok());
}

#[test]
fn kernel_casefolded_directory() {
    let mut dev = mem(KERNEL);
    let mut fs = F2fs::open(&mut dev).unwrap();
    assert_eq!(
        names(&mut fs, &mut dev, "/cf"),
        set(&["MixedCase.TXT", "lower"])
    );
    let ino = fs.resolve_path(&mut dev, "/cf/MixedCase.TXT").unwrap();
    for alias in [
        "/cf/mixedcase.txt",
        "/cf/MIXEDCASE.TXT",
        "/cf/mIxEdCaSe.TxT",
    ] {
        assert_eq!(fs.resolve_path(&mut dev, alias).unwrap(), ino, "{alias}");
    }
    assert_eq!(
        read_all(&mut fs, &mut dev, "/cf/mixedcase.txt"),
        b"casefolded\n"
    );
    assert_eq!(read_all(&mut fs, &mut dev, "/cf/LOWER"), b"lower\n");
    assert!(fs.resolve_path(&mut dev, "/cf/mixedcase").is_err());
    // Outside a casefolded directory case matters.
    assert!(fs.resolve_path(&mut dev, "/plain/HELLO.TXT").is_err());
}

/// One file per codec / cluster size / checksum setting, written by the
/// kernel: `(name, algorithm id, log cluster size, checksum, contents)`.
#[test]
fn kernel_compressed_files() {
    let mut lzo_l2 = blocky(41, 4096 * 26 + 1500);
    lzo_l2[4096 * 8..4096 * 12].copy_from_slice(&noise(51, 4096 * 4));
    lzo_l2[4096 * 17 + 100..4096 * 17 + 190].copy_from_slice(&b"REWRITTEN".repeat(10));
    let cases: Vec<(&str, u8, u8, bool, Vec<u8>)> = vec![
        ("lzo_l2.bin", 0, 2, false, lzo_l2),
        ("lz4_l3_chk.bin", 1, 3, true, blocky(42, 4096 * 40 + 7)),
        ("lz4hc_l4.bin", 1, 4, false, blocky(43, 4096 * 50)),
        ("zstd_l5_chk.bin", 2, 5, true, blocky(44, 4096 * 70 + 1)),
        ("lzorle_l6.bin", 3, 6, false, zeroy(45, 4096 * 150 + 99)),
        ("lzo_l7.bin", 0, 7, false, blocky(46, 4096 * 260)),
        ("zstd_l8.bin", 2, 8, false, blocky(47, 4096 * 520 + 4000)),
        ("lzorle_l2_chk.bin", 3, 2, true, zeroy(48, 4096 * 21)),
        ("released.bin", 1, 2, false, blocky(49, 4096 * 16)),
    ];
    let mut dev = mem(KERNEL);
    let mut fs = F2fs::open(&mut dev).unwrap();
    assert_eq!(
        names(&mut fs, &mut dev, "/comp"),
        cases.iter().map(|c| c.0.to_string()).collect()
    );
    for (name, algorithm, log_cluster, chksum, want) in &cases {
        let path = format!("/comp/{name}");
        assert_same(&read_all(&mut fs, &mut dev, &path), want, name);
        let (inode, compressed) = compress_info(&mut fs, &mut dev, &path);
        assert!(compressed, "{name}: first cluster is compressed");
        assert_eq!(inode.compress_algorithm, *algorithm, "{name}");
        assert_eq!(inode.log_cluster_size, *log_cluster, "{name}");
        assert_eq!(inode.compress_flag & 1 != 0, *chksum, "{name}");
        assert!(inode.compr_blocks > 0 || *name == "released.bin", "{name}");
        assert_eq!(
            inode.inline_flags & 0x80 != 0,
            *name == "released.bin",
            "{name}: released flag"
        );

        // Random access across cluster boundaries.
        let mut r = fs.open_file_seekable(&mut dev, &path).unwrap();
        let len = want.len() as u64;
        let cluster = 4096u64 << log_cluster;
        for off in [len - 1, cluster - 3, 0, cluster * 2 - 4097, len / 2, 1] {
            let off = off.min(len - 1);
            let mut buf = vec![0u8; 9000];
            r.seek(SeekFrom::Start(off)).unwrap();
            let mut n = 0;
            while n < buf.len() {
                match r.read(&mut buf[n..]).unwrap() {
                    0 => break,
                    k => n += k,
                }
            }
            let end = (off as usize + 9000).min(want.len());
            assert_eq!(buf[..n], want[off as usize..end], "{name} at {off}");
        }
    }

    // lzo_l2.bin mixes compressed clusters with a raw one (the noise at
    // cluster 2) and a partial tail cluster.
    let ino = fs.resolve_path(&mut dev, "/comp/lzo_l2.bin").unwrap();
    let (_, inode) = fs.read_inode(&mut dev, ino).unwrap();
    let mut map = |blk: u64| {
        logical_to_physical(&mut dev, fs.superblock(), fs.checkpoint(), &inode, blk).unwrap()
    };
    assert_eq!(map(4), COMPRESS_ADDR);
    assert_ne!(map(8), COMPRESS_ADDR, "noise cluster is stored raw");
    assert_eq!(map(16), COMPRESS_ADDR, "rewritten cluster was recompressed");
    assert_ne!(map(24), COMPRESS_ADDR, "partial tail cluster is stored raw");
}

/// The volume has two checkpoint packs; the reader takes the newer valid
/// one and falls back when the head or the closing block of that pack
/// is damaged.
#[test]
fn checkpoint_pack_fallback() {
    let base = cached(KERNEL);
    let (head, total, version) = {
        let mut dev = MemoryBackend::from_bytes(base.to_vec());
        let fs = F2fs::open(&mut dev).unwrap();
        let cp = fs.checkpoint();
        (
            cp.head_blkaddr as usize,
            cp.cp_pack_total_block_count as usize,
            cp.version,
        )
    };
    assert!(total > 2 && version > 1);
    for victim in [head, head + total - 1] {
        let mut bytes = base.to_vec();
        bytes[victim * 4096 + 9] ^= 0x40;
        let mut dev = MemoryBackend::from_bytes(bytes);
        let mut fs = F2fs::open(&mut dev).expect("falls back to the other pack");
        assert!(fs.checkpoint().version < version, "block {victim}");
        assert_ne!(fs.checkpoint().head_blkaddr as usize, head);
        assert!(!names(&mut fs, &mut dev, "/").is_empty());
    }
    // Both packs damaged: no volume.
    let other = {
        let mut bytes = base.to_vec();
        bytes[head * 4096 + 9] ^= 0x40;
        let mut dev = MemoryBackend::from_bytes(bytes);
        F2fs::open(&mut dev).unwrap().checkpoint().head_blkaddr as usize
    };
    let mut bytes = base.to_vec();
    bytes[head * 4096 + 9] ^= 0x40;
    bytes[other * 4096 + 9] ^= 0x40;
    assert!(F2fs::open(&mut MemoryBackend::from_bytes(bytes)).is_err());
}

// ---------------------------------------------------------------------
// Kernel-written fscrypt image
// ---------------------------------------------------------------------

const ENC: &str = "f2fs_enc.img.zst";
const KEY_ID: &str = "7592eda44502abd7e00b0432c001acee";
const V1_DESCRIPTOR: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

fn v2_key() -> Vec<u8> {
    (0..64u32).map(|i| (i * 3 + 1) as u8).collect()
}

fn v1_key() -> Vec<u8> {
    (0..64u32).map(|i| (i * 5 + 7) as u8).collect()
}

fn enc_expect() -> String {
    String::from_utf8(fixture("f2fs_enc_expect.txt")).unwrap()
}

/// `(directory, policy version, contents mode, filenames mode, flags)`
/// in creation order; `big.bin` in the n-th is `blocky(60 + n, 4196)`.
const POLICIES: &[(&str, u8, u8, u8, u8)] = &[
    ("v2_default", 2, 1, 4, 0x02),
    ("v2_adiantum", 2, 9, 9, 0x07),
    ("v2_adiantum_perfile", 2, 9, 9, 0x03),
    ("v2_lblk64", 2, 1, 4, 0x0A),
    ("v2_lblk32", 2, 1, 4, 0x12),
    ("v2_aes128", 2, 5, 6, 0x01),
    ("v2_hctr2", 2, 1, 10, 0x00),
    ("v2_sm4", 2, 7, 8, 0x02),
    ("v1_default", 1, 1, 4, 0x02),
    ("v1_adiantum", 1, 9, 9, 0x07),
    ("v1_aes128", 1, 5, 6, 0x00),
];

fn open_enc(dev: &mut MemoryBackend, v2: bool, v1: bool) -> F2fs {
    let mut master_keys = Vec::new();
    if v2 {
        master_keys.push(MasterKey {
            raw: v2_key(),
            descriptor: None,
        });
    }
    if v1 {
        master_keys.push(MasterKey {
            raw: v1_key(),
            descriptor: Some(V1_DESCRIPTOR),
        });
    }
    F2fs::open_with(
        dev,
        OpenOptions {
            master_keys,
            ..Default::default()
        },
    )
    .unwrap()
}

#[test]
fn encrypted_trees_with_keys() {
    let mut dev = mem(ENC);
    // Keys can also be added after opening; the identifier is the one
    // fscryptctl printed.
    let mut fs = F2fs::open(&mut dev).unwrap();
    assert_eq!(hex(&fs.add_master_key(&v2_key()).unwrap()), KEY_ID);
    fs.add_master_key_with_descriptor(V1_DESCRIPTOR, &v1_key())
        .unwrap();
    assert!(fs.add_master_key(&[1, 2, 3]).is_err());

    let expect = enc_expect();
    let made: BTreeSet<String> = expect
        .lines()
        .filter_map(|l| l.strip_prefix("dir|"))
        .map(str::to_string)
        .collect();
    let mut want_dirs: BTreeSet<String> = POLICIES.iter().map(|p| p.0.to_string()).collect();
    want_dirs.insert("v2_casefold".into());
    assert_eq!(made, want_dirs, "every policy was accepted by the kernel");
    assert_eq!(names(&mut fs, &mut dev, "/enc"), want_dirs);

    for (n, &(dir, version, contents, filenames, flags)) in POLICIES.iter().enumerate() {
        let d = format!("/enc/{dir}");
        let p = fs.encryption_policy(&mut dev, &d).unwrap().unwrap();
        assert_eq!(
            (p.version, p.contents_mode, p.filenames_mode, p.flags),
            (version, contents, filenames, flags),
            "{dir}"
        );
        assert!(p.unlocked, "{dir}");
        match p.master_key {
            PolicyKey::Identifier(id) => assert_eq!((version, hex(&id).as_str()), (2, KEY_ID)),
            PolicyKey::Descriptor(desc) => assert_eq!((version, desc), (1, V1_DESCRIPTOR)),
        }
        let mut want = set(&["big.bin", "sub", "link"]);
        if dir == "v2_default" {
            want.extend(["L".repeat(200), "longlink".into(), "comp".into()]);
        }
        assert_eq!(names(&mut fs, &mut dev, &d), want, "{dir}");
        assert_same(
            &read_all(&mut fs, &mut dev, &format!("{d}/big.bin")),
            &blocky(60 + n as u32, 4196),
            &format!("{dir}/big.bin"),
        );
        assert_eq!(
            names(&mut fs, &mut dev, &format!("{d}/sub")),
            set(&["nested.txt"])
        );
        assert_eq!(
            read_all(&mut fs, &mut dev, &format!("{d}/sub/nested.txt")),
            format!("nested in {dir}\n").as_bytes(),
            "{dir}"
        );
        assert_eq!(
            fs.read_symlink(&mut dev, &format!("{d}/link")).unwrap(),
            format!("target-of-{dir}"),
            "{dir}"
        );
        // Files inherit the directory's policy.
        let fp = fs
            .encryption_policy(&mut dev, &format!("{d}/big.bin"))
            .unwrap()
            .unwrap();
        assert_eq!(fp.master_key, p.master_key);
        // Seeking into the second block decrypts it on its own.
        let mut r = fs
            .open_file_seekable(&mut dev, &format!("{d}/big.bin"))
            .unwrap();
        r.seek(SeekFrom::Start(4090)).unwrap();
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, blocky(60 + n as u32, 4196)[4090..], "{dir}");
    }
    assert!(fs.encryption_policy(&mut dev, "/enc").unwrap().is_none());

    // A long encrypted symlink, an empty file with a 200-byte name.
    assert_eq!(
        fs.read_symlink(&mut dev, "/enc/v2_default/longlink")
            .unwrap(),
        format!("{}end", "s/".repeat(600))
    );
    assert!(
        read_all(
            &mut fs,
            &mut dev,
            &format!("/enc/v2_default/{}", "L".repeat(200))
        )
        .is_empty()
    );

    // Encrypted and compressed: the compressed blocks are encrypted as
    // the logical blocks whose slots they fill.
    let packed = "/enc/v2_default/comp/packed.bin";
    assert_same(
        &read_all(&mut fs, &mut dev, packed),
        &blocky(80, 4096 * 12 + 5),
        "packed.bin",
    );
    let (inode, compressed) = compress_info(&mut fs, &mut dev, packed);
    assert!(compressed && inode.is_encrypted());
    assert_eq!((inode.compress_algorithm, inode.log_cluster_size), (1, 2));

    // Encrypted + casefolded: names hash with the keyed SipHash.
    let cf = "/enc/v2_casefold";
    let entries = fs.list_path(&mut dev, cf).unwrap();
    assert_eq!(entries.len(), 301);
    for e in &entries {
        let exact = fs
            .resolve_path(&mut dev, &format!("{cf}/{}", e.name))
            .unwrap();
        assert_eq!(exact, e.inode, "{}", e.name);
        let lower = fs
            .resolve_path(&mut dev, &format!("{cf}/{}", e.name.to_lowercase()))
            .unwrap();
        assert_eq!(lower, e.inode, "{} (folded)", e.name);
    }
    assert_eq!(
        read_all(&mut fs, &mut dev, &format!("{cf}/MIXEDcase.txt")),
        b"folded and encrypted\n"
    );
    assert!(
        fs.resolve_path(&mut dev, &format!("{cf}/entry_300"))
            .is_err()
    );

    // stat as the kernel reports it with the keys loaded (symlink sizes
    // are the target lengths).
    assert_eq!(check_stat_lines(&mut fs, &mut dev, &expect), 35);
}

#[test]
fn encrypted_trees_without_keys() {
    let expect = enc_expect();
    // directory (relative to /enc) -> { no-key name -> inode }
    let mut want: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();
    for line in expect.lines().filter(|l| l.starts_with("nokey|")) {
        let f: Vec<&str> = line.split('|').collect();
        want.entry(f[1].to_string())
            .or_default()
            .insert(f[2].to_string(), f[3].parse().unwrap());
    }
    assert_eq!(want.len(), 12 + 11 + 1, "12 trees, their sub dirs, comp");

    let mut dev = mem(ENC);
    let mut fs = F2fs::open(&mut dev).unwrap();
    // The top level is not encrypted.
    assert_eq!(names(&mut fs, &mut dev, "/enc").len(), 12);
    let mut files = 0;
    for (dir, entries) in &want {
        let path = format!("/enc/{dir}");
        let got: BTreeMap<String, u32> = fs
            .list_path(&mut dev, &path)
            .unwrap_or_else(|e| panic!("list {path}: {e}"))
            .into_iter()
            .map(|e| (e.name, e.inode))
            .collect();
        assert_eq!(
            &got, entries,
            "{dir}: no-key names as the kernel shows them"
        );
        let kinds: BTreeMap<String, EntryKind> = fs
            .list_path(&mut dev, &path)
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.kind))
            .collect();
        for (name, ino) in entries {
            // No-key names resolve, as they do on a mounted volume.
            let child = format!("{path}/{name}");
            assert_eq!(fs.resolve_path(&mut dev, &child).unwrap(), *ino, "{child}");
            let a = fs.attrs(&mut dev, &child).unwrap();
            assert_eq!(a.inode, *ino);
            match kinds[name] {
                EntryKind::Regular => {
                    let err = fs.open_file_reader(&mut dev, &child).err().expect("locked");
                    assert!(
                        matches!(&err, fstool::Error::Unsupported(m) if m.contains("encrypted")
                            && m.contains("key")),
                        "{err}"
                    );
                    files += 1;
                }
                EntryKind::Symlink => {
                    assert!(matches!(
                        fs.read_symlink(&mut dev, &child),
                        Err(fstool::Error::Unsupported(_))
                    ));
                }
                _ => {}
            }
        }
        // A plaintext name is not a no-key name.
        assert!(
            fs.resolve_path(&mut dev, &format!("{path}/big.bin"))
                .is_err()
        );
    }
    assert!(files > 300);

    // The message names the key to supply.
    let p = fs
        .encryption_policy(&mut dev, "/enc/v2_default")
        .unwrap()
        .unwrap();
    assert!(!p.unlocked);
    let file = fs
        .list_path(&mut dev, "/enc/v2_default")
        .unwrap()
        .into_iter()
        .find(|e| e.kind == EntryKind::Regular)
        .unwrap();
    let err = fs
        .open_file_reader(&mut dev, &format!("/enc/v2_default/{}", file.name))
        .err()
        .expect("locked");
    assert!(err.to_string().contains(KEY_ID), "{err}");

    // Each key unlocks only the policies that name it.
    let mut dev = mem(ENC);
    let mut fs = open_enc(&mut dev, true, false);
    assert!(names(&mut fs, &mut dev, "/enc/v2_default").contains("big.bin"));
    assert!(!names(&mut fs, &mut dev, "/enc/v1_default").contains("big.bin"));
    assert!(
        fs.open_file_reader(&mut dev, "/enc/v1_default/big.bin")
            .is_err()
    );
    let mut dev = mem(ENC);
    let mut fs = open_enc(&mut dev, false, true);
    assert!(names(&mut fs, &mut dev, "/enc/v1_adiantum").contains("big.bin"));
    assert!(!names(&mut fs, &mut dev, "/enc/v2_adiantum").contains("big.bin"));

    // A wrong key under the right v1 descriptor yields names that do
    // not match, never a panic.
    let mut dev = mem(ENC);
    let mut fs = F2fs::open(&mut dev).unwrap();
    fs.add_master_key_with_descriptor(V1_DESCRIPTOR, &[0x5A; 64])
        .unwrap();
    let _ = fs.list_path(&mut dev, "/enc/v1_default");
    assert!(
        fs.open_file_reader(&mut dev, "/enc/v1_default/big.bin")
            .is_err()
    );
}

// ---------------------------------------------------------------------
// Two-device volume
// ---------------------------------------------------------------------

#[test]
fn multi_device_volume() {
    let second = || -> Box<dyn BlockDevice> { Box::new(mem("f2fs_multidev_1.img.zst")) };
    let mut dev = mem("f2fs_multidev_0.img.zst");
    assert!(fstool::fs::f2fs::probe(&mut dev).unwrap());

    // Without the second device the volume cannot be opened, and the
    // error says what is missing.
    let err = F2fs::open(&mut dev).err().expect("needs both devices");
    assert!(
        matches!(&err, fstool::Error::InvalidArgument(m) if m.contains("2 device")),
        "{err}"
    );
    let err = F2fs::open_with(
        &mut dev,
        OpenOptions {
            extra_devices: vec![second(), second()],
            ..Default::default()
        },
    )
    .err()
    .expect("one device too many");
    assert!(matches!(err, fstool::Error::InvalidArgument(_)));

    let mut fs = F2fs::open_with(
        &mut dev,
        OpenOptions {
            extra_devices: vec![second()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(fs.superblock().devices.len(), 2);
    assert_eq!(fs.total_bytes(), 80 << 20);
    assert_eq!(
        names(&mut fs, &mut dev, "/"),
        set(&[
            "first.txt",
            "fill_0.bin",
            "fill_1.bin",
            "fill_2.bin",
            "fill_3.bin",
            "last.txt"
        ])
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/first.txt"),
        b"on the first device\n"
    );
    for i in 0..4u32 {
        assert_same(
            &read_all(&mut fs, &mut dev, &format!("/fill_{i}.bin")),
            &chunky(90 + i, 9 << 20),
            &format!("fill_{i}.bin"),
        );
    }
    assert_eq!(read_all(&mut fs, &mut dev, "/last.txt"), text(99, 10000));
    // Through the trait object too.
    let mut via_trait = Vec::new();
    Filesystem::open_file_ro(&mut fs, &mut dev, Path::new("/last.txt"))
        .unwrap()
        .read_to_end(&mut via_trait)
        .unwrap();
    assert_eq!(via_trait, text(99, 10000));

    // The data really spans both devices: with a blank second device
    // some file no longer reads back.
    let blank: Box<dyn BlockDevice> = Box::new(MemoryBackend::new(40 << 20));
    let mut dev = mem("f2fs_multidev_0.img.zst");
    let mut fs = F2fs::open_with(
        &mut dev,
        OpenOptions {
            extra_devices: vec![blank],
            ..Default::default()
        },
    )
    .unwrap();
    let mut intact = 0;
    for i in 0..4u32 {
        let mut out = Vec::new();
        let ok = fs
            .open_file_reader(&mut dev, &format!("/fill_{i}.bin"))
            .and_then(|mut r| Ok(r.read_to_end(&mut out)?))
            .is_ok();
        if ok && out == chunky(90 + i, 9 << 20) {
            intact += 1;
        }
    }
    assert!(intact < 4, "second device holds file data");

    // A second device shorter than its table row is rejected.
    let short: Box<dyn BlockDevice> = Box::new(MemoryBackend::new(1 << 20));
    let mut dev = mem("f2fs_multidev_0.img.zst");
    assert!(
        F2fs::open_with(
            &mut dev,
            OpenOptions {
                extra_devices: vec![short],
                ..Default::default()
            },
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------
// Robustness: truncated and bit-flipped images never panic or hang
// ---------------------------------------------------------------------

/// A fixture image with a length limit and byte patches applied on read,
/// so each mutation costs no copy of the image.
struct Mutated {
    base: Arc<Vec<u8>>,
    len: u64,
    patches: Vec<(u64, u8)>,
    pos: u64,
}

impl Mutated {
    fn new(base: Arc<Vec<u8>>) -> Self {
        let len = base.len() as u64;
        Self {
            base,
            len,
            patches: Vec::new(),
            pos: 0,
        }
    }
}

impl Read for Mutated {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = self.pos.min(self.len) as usize;
        let n = buf.len().min(self.len as usize - start);
        buf[..n].copy_from_slice(&self.base[start..start + n]);
        for &(off, xor) in &self.patches {
            if off >= start as u64 && off < (start + n) as u64 {
                buf[(off - start as u64) as usize] ^= xor;
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for Mutated {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("read-only"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Mutated {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(n) => n,
            SeekFrom::Current(d) => self.pos.saturating_add_signed(d),
            SeekFrom::End(d) => self.len.saturating_add_signed(d),
        };
        Ok(self.pos)
    }
}

impl BlockDevice for Mutated {
    fn block_size(&self) -> u32 {
        512
    }
    fn total_size(&self) -> u64 {
        self.len
    }
    fn sync(&mut self) -> fstool::Result<()> {
        Ok(())
    }
}

/// Walk what is reachable through the `Filesystem` trait, tolerating
/// every error. Bounded in depth, entries per directory, total entries
/// and bytes read per file, so a corrupt image cannot make the walk
/// itself run away and the big directories do not starve the rest of
/// the tree.
fn walk(fs: &mut F2fs, dev: &mut dyn BlockDevice, dir: &str, depth: u32, budget: &mut u32) {
    let Ok(entries) = Filesystem::list(fs, dev, Path::new(dir)) else {
        return;
    };
    for e in entries.into_iter().take(20) {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
        let p = Path::new(&path);
        let _ = Filesystem::getattr(fs, dev, p);
        let _ = Filesystem::list_xattrs(fs, dev, p);
        match e.kind {
            EntryKind::Dir if depth < 6 => walk(fs, dev, &path, depth + 1, budget),
            EntryKind::Symlink => {
                let _ = Filesystem::read_symlink(fs, dev, p);
            }
            EntryKind::Regular => {
                if let Ok(mut r) = Filesystem::open_file_ro(fs, dev, p) {
                    let len = r.len();
                    let mut buf = vec![0u8; 16384];
                    // The head and the tail (two clusters of a
                    // compressed file).
                    for off in [0, len.saturating_sub(5000)] {
                        if r.seek(SeekFrom::Start(off)).is_err() {
                            break;
                        }
                        for _ in 0..2 {
                            match r.read(&mut buf) {
                                Ok(n) if n > 0 => {}
                                _ => break,
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn exercise(dev: &mut Mutated, keys: bool, extra: Option<&Arc<Vec<u8>>>) {
    let _ = fstool::fs::f2fs::probe(dev);
    let mut opts = OpenOptions::default();
    if keys {
        opts.master_keys = vec![
            MasterKey {
                raw: v2_key(),
                descriptor: None,
            },
            MasterKey {
                raw: v1_key(),
                descriptor: Some(V1_DESCRIPTOR),
            },
        ];
    }
    if let Some(extra) = extra {
        opts.extra_devices = vec![Box::new(Mutated::new(extra.clone()))];
    }
    let Ok(mut fs) = F2fs::open_with(dev, opts) else {
        return;
    };
    let _ = Filesystem::statfs(&mut fs, dev);
    let mut budget = 400;
    walk(&mut fs, dev, "/", 0, &mut budget);
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Blocks of the image that hold anything: the superblocks, checkpoint
/// packs, NAT/SIT/SSA and every written node and data block.
fn used_blocks(img: &[u8]) -> Vec<u64> {
    img.chunks(4096)
        .enumerate()
        .filter(|(_, b)| b.iter().any(|&x| x != 0))
        .map(|(i, _)| i as u64)
        .collect()
}

fn fuzz_image(name: &'static str, keys: bool, extra: Option<&'static str>, seed: u64) {
    let base = cached(name);
    let extra = extra.map(cached);
    let used = used_blocks(&base);
    assert!(used.len() > 20);
    let mut rng = Rng(seed);

    // The pristine image walks without error first (sanity of the walk).
    exercise(&mut Mutated::new(base.clone()), keys, extra.as_ref());

    // Truncations: inside the superblock area, at and inside used blocks,
    // and at arbitrary offsets.
    let mut cuts: Vec<u64> = vec![0, 1, 1023, 1024, 1500, 4096, 5120, 8191, 8192, 12288];
    for _ in 0..40 {
        let blk = used[(rng.next() % used.len() as u64) as usize];
        cuts.push(blk * 4096 + rng.next() % 4097);
    }
    for _ in 0..10 {
        cuts.push(rng.next() % base.len() as u64);
    }
    for cut in cuts {
        let mut dev = Mutated::new(base.clone());
        dev.len = cut.min(base.len() as u64);
        exercise(&mut dev, keys, extra.as_ref());
    }

    // Bit flips: one to three bytes per round, in used blocks, biased
    // towards the head of the block where headers live.
    for round in 0..200 {
        let mut dev = Mutated::new(base.clone());
        for _ in 0..1 + round % 3 {
            let blk = used[(rng.next() % used.len() as u64) as usize];
            let within = if rng.next().is_multiple_of(3) {
                rng.next() % 4096
            } else {
                rng.next() % 400
            };
            let xor = match rng.next() % 4 {
                0 => 0xFF,
                1 => 0x80,
                _ => 1 << (rng.next() % 8),
            };
            dev.patches.push((blk * 4096 + within, xor));
        }
        exercise(&mut dev, keys, extra.as_ref());
    }
}

#[test]
fn robust_kernel_image() {
    fuzz_image(KERNEL, false, None, 0x9E37_79B9_7F4A_7C15);
}

#[test]
fn robust_encrypted_image() {
    fuzz_image(ENC, true, None, 0xD1B5_4A32_D192_ED03);
    fuzz_image(ENC, false, None, 0x94D0_49BB_1331_11EB);
}

#[test]
fn robust_sload_image() {
    fuzz_image("f2fs_sload_lzo.img.zst", false, None, 0xBF58_476D_1CE4_E5B9);
}

#[test]
fn robust_multi_device_image() {
    fuzz_image(
        "f2fs_multidev_0.img.zst",
        false,
        Some("f2fs_multidev_1.img.zst"),
        0x2545_F491_4F6C_DD1D,
    );
}
