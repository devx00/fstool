//! XFS read path against images made by real xfsprogs and the Linux
//! kernel, compared with a manifest the kernel produced from the same
//! mount.
//!
//! # Fixtures
//!
//! Built by `tests/xfs_mkfixtures.sh` + `tests/xfs_populate.py` in a
//! privileged `debian:trixie-slim` container (xfsprogs 6.13.0, python
//! 3.13.5) on Linux 6.8.0-100-generic (aarch64), never on the host. `TEST_DIR=1 TEST_DEV=1 QA_CHECK_FS=1` in the environment lets
//! mkfs.xfs make filesystems under 300 MiB. Each image was created with
//! `truncate`, formatted, loop-mounted (`-o noatime`), populated,
//! unmounted, remounted read-only to dump the manifest (`lstat`,
//! `listxattr`/`getxattr`, `readlink`, an FNV-1a hash of every file,
//! `statvfs`), then had its (clean) log zeroed with
//! `xfs_db -x -c "logformat -c 9"` so it compresses, was checked with
//! `xfs_repair -n` and packed with `xz -9e`.
//!
//! ```text
//! xfs_v5.img (40 MiB)
//!   mkfs.xfs -b size=1024 -n size=4096 -i size=512,nrext64=1,sparse=1 -d agcount=2
//!            -m crc=1,reflink=1,bigtime=1,inobtcount=1,rmapbt=0,finobt=1 -L v5fix
//! xfs_v4.img (34 MiB)
//!   mkfs.xfs -b size=512 -n size=4096,ftype=0 -m crc=0 -i size=256 -d agcount=2 -L v4fix
//! xfs_v4ft.img (20 MiB)
//!   mkfs.xfs -b size=4096 -n size=8192,ftype=1 -m crc=0 -i size=256 -L v4ftfix
//! xfs_rt.img (20 MiB data device; the 4 MiB realtime device is not kept)
//!   mkfs.xfs -b size=4096 -m crc=1,reflink=0 -r rtdev=rtdev.img,extsize=4096 -L rtfix
//!   mount -o rtdev=/dev/loopN; echo > normal.txt;
//!   xfs_io -f -c "chattr +r" -c "pwrite -S 0x52 0 20000" realtime.bin; mkdir dir; echo > dir/nested.txt
//! ```
//!
//! Population of the first three (a Python script using plain syscalls,
//! `xfs_io` for `falloc` / `fpunch` / `chproj` / `resblks`, and
//! `cp --reflink=always`):
//!
//! - `/sf` shortform directory (file, dir, symlink, a non-UTF-8 name, an
//!   xattr on the directory); `/blockdir`, `/leafdir`, `/nodedir` of
//!   generated names; `/spino` (v5) created while free space was cut into
//!   31-block pieces so its inodes sit in sparse chunks (`xfs_db` shows
//!   `holemask 0xff` inobt records).
//! - `/btdir` and `/attrs/btfork`: filled while free space consisted of
//!   isolated single blocks (`falloc` everything with the reserve pool at
//!   0, `fpunch` every other block), so each block they gained is its own
//!   extent. `/btdir` entries are hard links to `/btsrc`.
//! - `/attrs/{short,leaf,node,deep,remote}`, `/attrs/symlink`; remote
//!   values of 3000, 60000 and 65536 bytes.
//! - `/files/{big,sparse,prealloc,prealloc_only,frag}` and (v5)
//!   `reflink_src` / `reflink_dst`; `/links/{inline,remote}` (1010-byte
//!   target); `/special/{chr,blk,fifo,sock}`; `/hard/{a,b,c}`;
//!   `/meta/{owned,proj}` and (v5) `/meta/{future,past}`.
//!
//! On-disk forms reached, as `xfs_db` reports them (and as the tests
//! assert through `stat_path`):
//!
//! ```text
//!                 v5                               v4
//! /sf             local, attr local                local, attr local
//! /blockdir       extents (1)                      extents (1)
//! /leafdir        extents (5)                      extents (4)
//! /nodedir        extents (7), da node             btree level 1 (9 extents)
//! /btdir          btree level 2 (1494 extents)     btree level 2 (547 extents)
//! /files/frag     btree level 2 (3966 extents)     btree level 2 (1534 extents)
//! /attrs/leaf     attr extents, one leaf           attr extents, one leaf
//! /attrs/node     da node level 1                  da node level 1
//! /attrs/deep     da node level 2                  da node level 2
//! /attrs/btfork   attr btree level 1 (143 ext.)    attr btree level 2 (84 ext.)
//! ```
//!
//! Hand-made, because no obtainable tool writes them: the version-1 inode
//! (a v4 fixture inode patched in memory here) and a remote symlink split
//! over two extents (unit test in `src/fs/xfs/read.rs`).

#![cfg(all(feature = "xfs", feature = "xz"))]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, LazyLock};

use fstool::block::{BlockDevice, MemoryBackend};
use fstool::compression::{Algo, decompress};
use fstool::fs::xfs::{self, Xfs};
use fstool::fs::{EntryKind, Filesystem};

// ---------------------------------------------------------------- fixtures

fn load(name: &str) -> Arc<Vec<u8>> {
    let path = format!("{}/tests/{name}.img.xz", env!("CARGO_MANIFEST_DIR"));
    let packed = std::fs::read(&path).unwrap();
    Arc::new(decompress(Algo::Xz, &packed, 64 << 20).unwrap())
}

static V5: LazyLock<Arc<Vec<u8>>> = LazyLock::new(|| load("xfs_v5"));
static V4: LazyLock<Arc<Vec<u8>>> = LazyLock::new(|| load("xfs_v4"));
static V4FT: LazyLock<Arc<Vec<u8>>> = LazyLock::new(|| load("xfs_v4ft"));
static RT: LazyLock<Arc<Vec<u8>>> = LazyLock::new(|| load("xfs_rt"));

fn image(name: &str) -> Arc<Vec<u8>> {
    match name {
        "xfs_v5" => V5.clone(),
        "xfs_v4" => V4.clone(),
        "xfs_v4ft" => V4FT.clone(),
        "xfs_rt" => RT.clone(),
        _ => panic!("unknown fixture {name}"),
    }
}

/// Read-only device over a shared image, with optional truncation and
/// byte patches, and a log of the ranges read.
struct Overlay {
    base: Arc<Vec<u8>>,
    len: u64,
    patches: Vec<(u64, u8)>,
    pos: u64,
    log: Option<Vec<(u64, u32)>>,
}

impl Overlay {
    fn new(base: Arc<Vec<u8>>) -> Self {
        let len = base.len() as u64;
        Self {
            base,
            len,
            patches: Vec::new(),
            pos: 0,
            log: None,
        }
    }
}

impl Read for Overlay {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let n = out.len().min((self.len - self.pos) as usize);
        let start = self.pos as usize;
        out[..n].copy_from_slice(&self.base[start..start + n]);
        for &(off, val) in &self.patches {
            if off >= self.pos && off < self.pos + n as u64 {
                out[(off - self.pos) as usize] = val;
            }
        }
        if let Some(log) = &mut self.log {
            log.push((self.pos, n as u32));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for Overlay {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("read-only"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for Overlay {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(n) => n,
            SeekFrom::End(d) => (self.len as i64 + d) as u64,
            SeekFrom::Current(d) => (self.pos as i64 + d) as u64,
        };
        Ok(self.pos)
    }
}

impl BlockDevice for Overlay {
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

// ---------------------------------------------------------------- manifest

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The generator's value pattern: `pat(seed, n)` in the populate script.
fn pat(seed: usize, n: usize) -> Vec<u8> {
    (0..n)
        .map(|j| ((seed * 131 + j * 17 + (j >> 8)) % 251) as u8)
        .collect()
}

fn bulk_name(prefix: &str, i: usize, pad: usize) -> String {
    format!("{prefix}{i:05}_{}", "x".repeat(pad))
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Debug, Clone)]
struct Node {
    kind: char,
    /// Path as the reader spells it: "/" + lossy UTF-8.
    path: String,
    mode: u16,
    uid: u32,
    gid: u32,
    nlink: u32,
    size: u64,
    mtime: i64,
    ctime: i64,
    ino: u64,
    blocks: u64,
    extra: String,
}

#[derive(Default)]
struct Manifest {
    nodes: Vec<Node>,
    /// path → (name, length, fnv) for individually listed attributes.
    xattrs: BTreeMap<String, Vec<(String, usize, u64)>>,
    /// path → (prefix, count, value length) for generated attributes.
    bulk_xattrs: BTreeMap<String, (String, usize, usize)>,
    /// path → (prefix, count, name padding) for generated directories.
    bulk_dirs: BTreeMap<String, (String, usize, usize)>,
    /// f_bsize, f_blocks, f_bfree, f_files, f_ffree.
    statfs: [u64; 5],
}

impl Manifest {
    fn load(name: &str) -> Self {
        let text = std::fs::read_to_string(format!(
            "{}/tests/{name}.manifest",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut m = Manifest::default();
        let path_of = |hex: &str| format!("/{}", String::from_utf8_lossy(&unhex(hex)));
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            match f[0] {
                "X" => m.xattrs.entry(path_of(f[1])).or_default().push((
                    String::from_utf8(unhex(f[2])).unwrap(),
                    f[3].parse().unwrap(),
                    u64::from_str_radix(f[4], 16).unwrap(),
                )),
                "XB" => {
                    m.bulk_xattrs.insert(
                        path_of(f[1]),
                        (f[2].into(), f[3].parse().unwrap(), f[4].parse().unwrap()),
                    );
                }
                "B" => {
                    m.bulk_dirs.insert(
                        path_of(f[1]),
                        (f[2].into(), f[3].parse().unwrap(), f[4].parse().unwrap()),
                    );
                }
                "S" => {
                    for (slot, v) in m.statfs.iter_mut().zip(&f[1..]) {
                        *slot = v.parse().unwrap();
                    }
                }
                kind => m.nodes.push(Node {
                    kind: kind.chars().next().unwrap(),
                    path: path_of(f[1]),
                    mode: u16::from_str_radix(f[2], 8).unwrap(),
                    uid: f[3].parse().unwrap(),
                    gid: f[4].parse().unwrap(),
                    nlink: f[5].parse().unwrap(),
                    size: f[6].parse().unwrap(),
                    mtime: f[7].parse().unwrap(),
                    ctime: f[8].parse().unwrap(),
                    ino: f[9].parse().unwrap(),
                    blocks: f[10].parse().unwrap(),
                    extra: f[11].into(),
                }),
            }
        }
        m
    }

    fn node(&self, path: &str) -> &Node {
        self.nodes
            .iter()
            .find(|n| n.path == path)
            .unwrap_or_else(|| panic!("{path} not in manifest"))
    }

    fn children(&self, dir: &str) -> Vec<&Node> {
        let prefix = if dir == "/" {
            "/".to_string()
        } else {
            format!("{dir}/")
        };
        self.nodes
            .iter()
            .filter(|n| {
                n.path.len() > prefix.len()
                    && n.path.starts_with(&prefix)
                    && !n.path[prefix.len()..].contains('/')
            })
            .collect()
    }
}

fn kind_of(c: char) -> EntryKind {
    match c {
        'f' => EntryKind::Regular,
        'd' => EntryKind::Dir,
        'l' => EntryKind::Symlink,
        'c' => EntryKind::Char,
        'b' => EntryKind::Block,
        'p' => EntryKind::Fifo,
        's' => EntryKind::Socket,
        _ => panic!("kind {c}"),
    }
}

fn read_all(fs: &Xfs, dev: &mut dyn BlockDevice, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap_or_else(|e| panic!("open {path}: {e}"))
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("read {path}: {e}"));
    out
}

/// Compare everything the manifest records with what the reader returns.
fn check_tree(name: &str) {
    let m = Manifest::load(name);
    let mut dev = MemoryBackend::from_bytes(image(name).to_vec());
    assert!(xfs::probe(&mut dev).unwrap());
    let fs = Xfs::open(&mut dev).unwrap();
    let clamp = |t: i64| t.clamp(0, i64::from(u32::MAX)) as u32;

    for n in &m.nodes {
        let p = n.path.as_str();
        let st = fs
            .stat_path(&mut dev, p)
            .unwrap_or_else(|e| panic!("stat {p}: {e}"));
        assert_eq!(st.ino, n.ino, "{p} ino");
        assert_eq!(st.mtime.sec, n.mtime, "{p} mtime");
        assert_eq!(st.ctime.sec, n.ctime, "{p} ctime");
        assert_eq!(st.mode & 0o7777, n.mode, "{p} mode");

        let mut fs_dyn = Xfs::open(&mut dev).unwrap();
        let a = Filesystem::getattr(&mut fs_dyn, &mut dev, Path::new(p)).unwrap();
        assert_eq!(a.kind, kind_of(n.kind), "{p} kind");
        assert_eq!(a.mode, n.mode, "{p} mode");
        assert_eq!((a.uid, a.gid), (n.uid, n.gid), "{p} owner");
        assert_eq!(a.nlink, n.nlink, "{p} nlink");
        assert_eq!(a.size, n.size, "{p} size");
        assert_eq!(a.blocks, n.blocks, "{p} blocks");
        assert_eq!(a.mtime, clamp(n.mtime), "{p} mtime");
        assert_eq!(a.ctime, clamp(n.ctime), "{p} ctime");
        assert_eq!(a.inode, n.ino as u32, "{p} inode");

        match n.kind {
            'f' => {
                let data = read_all(&fs, &mut dev, p);
                assert_eq!(data.len() as u64, n.size, "{p} length");
                assert_eq!(format!("{:016x}", fnv(&data)), n.extra, "{p} content");
            }
            'l' => {
                let want = String::from_utf8(unhex(&n.extra)).unwrap();
                assert_eq!(fs.read_symlink(&mut dev, p).unwrap(), want, "{p} target");
            }
            'c' | 'b' => {
                let (maj, min) = n.extra.split_once(':').unwrap();
                let want = (maj.parse().unwrap(), min.parse().unwrap());
                assert_eq!(st.rdev, Some(want), "{p} rdev");
                assert_eq!(a.rdev, fstool::fs::devnum::encode_devnum(want.0, want.1));
            }
            'd' => {
                let listed = fs.list_path(&mut dev, p).unwrap();
                let got: BTreeSet<String> = listed.iter().map(|e| e.name.clone()).collect();
                assert_eq!(got.len(), listed.len(), "{p}: duplicate names");
                if let Some((prefix, count, pad)) = m.bulk_dirs.get(p) {
                    let want: BTreeSet<String> =
                        (0..*count).map(|i| bulk_name(prefix, i, *pad)).collect();
                    assert_eq!(got, want, "{p} listing");
                    assert!(listed.iter().all(|e| e.kind == EntryKind::Regular), "{p}");
                    for i in [0, count / 2, count - 1] {
                        let child = format!("{p}/{}", bulk_name(prefix, i, *pad));
                        let c = fs.stat_path(&mut dev, &child).unwrap();
                        assert_eq!(c.mode & 0o170000, 0o100000, "{child}");
                    }
                } else {
                    let kids = m.children(p);
                    let want: BTreeSet<String> = kids
                        .iter()
                        .map(|k| k.path.rsplit('/').next().unwrap().to_string())
                        .collect();
                    assert_eq!(got, want, "{p} listing");
                    for e in &listed {
                        let child = if p == "/" {
                            format!("/{}", e.name)
                        } else {
                            format!("{p}/{}", e.name)
                        };
                        let k = m.node(&child);
                        assert_eq!(e.kind, kind_of(k.kind), "{child} listed kind");
                        assert_eq!(e.inode, k.ino as u32, "{child} listed inode");
                    }
                }
            }
            _ => {}
        }

        // Extended attributes.
        let mut got: Vec<(String, Vec<u8>)> = fs
            .xattrs(&mut dev, p)
            .unwrap_or_else(|e| panic!("xattrs {p}: {e}"))
            .into_iter()
            .map(|x| (x.name, x.value))
            .collect();
        got.sort();
        if let Some((prefix, count, vlen)) = m.bulk_xattrs.get(p) {
            let want: Vec<(String, Vec<u8>)> = (0..*count)
                .map(|i| (format!("user.{prefix}{i:04}"), pat(i, *vlen)))
                .collect();
            assert_eq!(got.len(), want.len(), "{p} xattr count");
            assert!(got == want, "{p} xattr names / values differ");
        } else {
            let mut want = m.xattrs.get(p).cloned().unwrap_or_default();
            want.sort();
            let summary: Vec<(String, usize, u64)> = got
                .iter()
                .map(|(k, v)| (k.clone(), v.len(), fnv(v)))
                .collect();
            assert_eq!(summary, want, "{p} xattrs");
        }
    }

    // statfs: the kernel additionally holds back a small reserve.
    let s = fs.stats(&mut dev).unwrap();
    let [bsize, blocks, bfree, files, ffree] = m.statfs;
    assert_eq!(u64::from(s.block_size), bsize);
    assert_eq!(s.blocks, blocks);
    assert!(s.blocks_free >= bfree && s.blocks_free - bfree < blocks / 8);
    assert_eq!(s.inodes - s.inodes_free, files - ffree, "inodes in use");
    assert_eq!(s.name_max, 255);
}

#[test]
fn v5_tree_matches_kernel_view() {
    check_tree("xfs_v5");
}

#[test]
fn v4_tree_matches_kernel_view() {
    check_tree("xfs_v4");
}

#[test]
fn v4_ftype_tree_matches_kernel_view() {
    check_tree("xfs_v4ft");
}

// ------------------------------------------------------------ on-disk forms

const LOCAL: u8 = 1;
const EXTENTS: u8 = 2;
const BTREE: u8 = 3;

/// The fixtures really are in the forms the tests claim to cover.
#[test]
fn fixtures_reach_every_fork_form() {
    for name in ["xfs_v5", "xfs_v4"] {
        let mut dev = MemoryBackend::from_bytes(image(name).to_vec());
        let fs = Xfs::open(&mut dev).unwrap();
        let mut st = |p: &str| fs.stat_path(&mut dev, p).unwrap();
        let sf = st("/sf");
        assert_eq!((sf.format, sf.aformat), (LOCAL, LOCAL), "{name} /sf");
        assert_eq!(st("/blockdir").format, EXTENTS);
        assert_eq!(st("/blockdir").nextents, 1);
        assert_eq!(st("/leafdir").format, EXTENTS);
        assert!(st("/leafdir").nextents > 1);
        assert!(st("/nodedir").nextents > st("/leafdir").nextents);
        let bt = st("/btdir");
        assert_eq!(bt.format, BTREE, "{name} /btdir");
        assert!(bt.nextents > 500, "{name} /btdir has {}", bt.nextents);
        let frag = st("/files/frag");
        assert_eq!(frag.format, BTREE);
        assert!(frag.nextents > 1500);
        assert_eq!(st("/attrs/short").aformat, LOCAL);
        for p in ["/attrs/leaf", "/attrs/node", "/attrs/deep", "/attrs/remote"] {
            assert_eq!(st(p).aformat, EXTENTS, "{name} {p}");
        }
        let btfork = st("/attrs/btfork");
        assert_eq!(btfork.aformat, BTREE, "{name} /attrs/btfork");
        assert!(btfork.anextents > 80);
        assert_eq!(st("/links/inline").format, LOCAL);
        assert_eq!(st("/links/remote").format, EXTENTS);
    }
}

#[test]
fn superblock_variants() {
    let open = |name| {
        let mut dev = MemoryBackend::from_bytes(image(name).to_vec());
        Xfs::open(&mut dev).unwrap()
    };
    let v5 = open("xfs_v5");
    assert_eq!(
        (v5.block_size(), v5.inode_size(), v5.ag_count()),
        (1024, 512, 2)
    );
    assert!(v5.superblock().is_v5());
    assert_eq!(v5.superblock().dir_block_size(), 4096);
    assert!(v5.superblock().has_nrext64() && v5.superblock().has_bigtime());
    let v4 = open("xfs_v4");
    assert_eq!(
        (v4.block_size(), v4.inode_size(), v4.ag_count()),
        (512, 256, 2)
    );
    assert!(!v4.superblock().is_v5());
    assert_eq!(v4.superblock().dir_block_size(), 4096);
    let v4ft = open("xfs_v4ft");
    assert_eq!((v4ft.block_size(), v4ft.ag_count()), (4096, 1));
    assert_eq!(v4ft.superblock().dir_block_size(), 8192);
}

// ------------------------------------------------------------------- files

#[test]
fn unwritten_extents_read_as_zeros() {
    for name in ["xfs_v5", "xfs_v4", "xfs_v4ft"] {
        let mut dev = MemoryBackend::from_bytes(image(name).to_vec());
        let fs = Xfs::open(&mut dev).unwrap();
        let data = read_all(&fs, &mut dev, "/files/prealloc");
        assert_eq!(data.len(), 262144);
        assert!(data[..65536].iter().all(|&b| b == 0), "{name} head");
        assert!(data[65536..70536].iter().all(|&b| b == 0x5a), "{name} body");
        assert!(data[70536..].iter().all(|&b| b == 0), "{name} tail");
        let data = read_all(&fs, &mut dev, "/files/prealloc_only");
        assert_eq!(data.len(), 131072);
        assert!(data.iter().all(|&b| b == 0));
        assert!(
            fs.stat_path(&mut dev, "/files/prealloc_only")
                .unwrap()
                .nblocks
                > 0
        );
    }
}

#[test]
fn holes_and_exact_bytes() {
    for name in ["xfs_v5", "xfs_v4", "xfs_v4ft"] {
        let mut dev = MemoryBackend::from_bytes(image(name).to_vec());
        let fs = Xfs::open(&mut dev).unwrap();
        assert_eq!(read_all(&fs, &mut dev, "/small.txt"), b"hello xfs\n");
        assert!(read_all(&fs, &mut dev, "/empty").is_empty());
        assert_eq!(read_all(&fs, &mut dev, "/files/big"), pat(1, 300000));
        let sparse = read_all(&fs, &mut dev, "/files/sparse");
        assert_eq!(sparse.len(), 1048576 + 3 + 7000);
        assert_eq!(&sparse[..5000], &pat(2, 5000)[..]);
        assert!(sparse[5000..1048579].iter().all(|&b| b == 0));
        assert_eq!(&sparse[1048579..], &pat(3, 7000)[..]);
        // The hole is not allocated.
        let st = fs.stat_path(&mut dev, "/files/sparse").unwrap();
        assert!(st.nblocks * u64::from(fs.block_size()) < 200_000, "{name}");
    }
}

#[test]
fn fragmented_file_through_bmbt_and_seek() {
    for (name, bs, blocks) in [("xfs_v5", 1024usize, 2000usize), ("xfs_v4", 512, 800)] {
        let mut dev = MemoryBackend::from_bytes(image(name).to_vec());
        let fs = Xfs::open(&mut dev).unwrap();
        let data = read_all(&fs, &mut dev, "/files/frag");
        assert_eq!(data.len(), (blocks * 2 - 1) * bs);
        for i in 0..blocks {
            let tag = format!("blk{i:07}.").into_bytes();
            let want: Vec<u8> = tag.iter().copied().cycle().take(bs).collect();
            assert_eq!(
                &data[i * 2 * bs..i * 2 * bs + bs],
                &want[..],
                "{name} block {i}"
            );
            if i + 1 < blocks {
                let gap = &data[i * 2 * bs + bs..(i + 1) * 2 * bs];
                assert!(gap.iter().all(|&b| b == 0), "{name} gap {i}");
            }
        }
        // Random access through the seekable handle.
        let mut fs2 = Xfs::open(&mut dev).unwrap();
        let mut h = fs2
            .open_file_ro(&mut dev, Path::new("/files/frag"))
            .unwrap();
        assert_eq!(h.len(), data.len() as u64);
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..200 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let off = (x % data.len() as u64) as usize;
            let len = ((x >> 32) % 5000) as usize;
            let end = (off + len).min(data.len());
            h.seek(SeekFrom::Start(off as u64)).unwrap();
            let mut buf = vec![0u8; end - off];
            h.read_exact(&mut buf).unwrap();
            assert_eq!(buf, &data[off..end], "{name} read at {off}");
        }
        h.seek(SeekFrom::End(-5)).unwrap();
        let mut tail = Vec::new();
        h.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, &data[data.len() - 5..]);
    }
}

#[test]
fn reflinked_files_share_and_diverge() {
    let mut dev = MemoryBackend::from_bytes(image("xfs_v5").to_vec());
    let fs = Xfs::open(&mut dev).unwrap();
    let src = read_all(&fs, &mut dev, "/files/reflink_src");
    let dst = read_all(&fs, &mut dev, "/files/reflink_dst");
    assert_eq!(src, pat(4, 100000));
    let mut want = src.clone();
    want[50000..50016].copy_from_slice(b"CHANGED-IN-CLONE");
    assert_eq!(dst, want);
    // XFS_DIFLAG2_REFLINK on both.
    for p in ["/files/reflink_src", "/files/reflink_dst"] {
        assert_ne!(fs.stat_path(&mut dev, p).unwrap().flags2 & 0x2, 0, "{p}");
    }
}

// --------------------------------------------------------------- metadata

#[test]
fn inode_details() {
    let mut dev = MemoryBackend::from_bytes(image("xfs_v5").to_vec());
    let fs = Xfs::open(&mut dev).unwrap();
    let owned = fs.stat_path(&mut dev, "/meta/owned").unwrap();
    assert_eq!((owned.uid, owned.gid), (1234, 5678));
    assert_eq!(owned.mode, 0o100000 | 0o4751);
    assert_eq!(owned.version, 3);
    assert_eq!(
        (owned.atime.sec, owned.mtime.sec),
        (1_000_000_000, 1_000_000_001)
    );
    assert_eq!(owned.projid, 0);
    assert!(owned.crtime.is_some_and(|t| t.sec > 1_700_000_000));
    // Per-inode NREXT64 and BIGTIME flags.
    assert_eq!(owned.flags2 & 0x18, 0x18);
    assert_eq!(fs.stat_path(&mut dev, "/meta/proj").unwrap().projid, 42);

    // Bigtime: beyond 2106 and before 1970; the generic attrs clamp.
    let future = fs.stat_path(&mut dev, "/meta/future").unwrap();
    assert_eq!(future.mtime.sec, 7_258_118_400);
    let past = fs.stat_path(&mut dev, "/meta/past").unwrap();
    assert_eq!(past.mtime.sec, -86400);
    let mut fs = fs;
    let a = fs.getattr(&mut dev, Path::new("/meta/future")).unwrap();
    assert_eq!(a.mtime, u32::MAX);
    assert_eq!(
        fs.getattr(&mut dev, Path::new("/meta/past")).unwrap().mtime,
        0
    );

    let mut dev = MemoryBackend::from_bytes(image("xfs_v4").to_vec());
    let fs = Xfs::open(&mut dev).unwrap();
    let proj = fs.stat_path(&mut dev, "/meta/proj").unwrap();
    assert_eq!(
        (proj.projid, proj.version, proj.crtime.is_none()),
        (42, 2, true)
    );
    assert_eq!(fs.stat_path(&mut dev, "/hard/a").unwrap().nlink, 3);
    assert_eq!(
        fs.stat_path(&mut dev, "/hard/a").unwrap().ino,
        fs.stat_path(&mut dev, "/hard/c").unwrap().ino
    );
}

/// Hand-made: no current tool writes version-1 inodes, so one inode of the
/// v4 fixture is rewritten in memory as v1 (16-bit `di_onlink`, padding
/// where v2 has `di_nlink` and the project id).
#[test]
fn version_1_inode_link_count() {
    let mut bytes = image("xfs_v4").to_vec();
    let be32 = |b: &[u8], o: usize| u32::from_be_bytes(b[o..o + 4].try_into().unwrap());
    let (blocksize, agblocks) = (u64::from(be32(&bytes, 4)), u64::from(be32(&bytes, 84)));
    let inodesize = u64::from(u16::from_be_bytes([bytes[104], bytes[105]]));
    let (inopblog, agblklog) = (u32::from(bytes[123]), u32::from(bytes[124]));
    let ino = Manifest::load("xfs_v4").node("/meta/proj").ino;
    let off = ((ino >> (inopblog + agblklog)) * agblocks * blocksize
        + ((ino >> inopblog) & ((1 << agblklog) - 1)) * blocksize
        + (ino & ((1 << inopblog) - 1)) * inodesize) as usize;
    assert_eq!(&bytes[off..off + 2], b"IN");
    assert_eq!(bytes[off + 4], 2);
    bytes[off + 4] = 1;
    bytes[off + 6..off + 8].copy_from_slice(&7u16.to_be_bytes());
    bytes[off + 16..off + 24].fill(0xee);
    let mut dev = MemoryBackend::from_bytes(bytes);
    let mut fs = Xfs::open(&mut dev).unwrap();
    let st = fs.stat_path(&mut dev, "/meta/proj").unwrap();
    assert_eq!((st.version, st.nlink, st.projid), (1, 7, 0));
    assert_eq!(
        fs.getattr(&mut dev, Path::new("/meta/proj")).unwrap().nlink,
        7
    );
    assert_eq!(read_all(&fs, &mut dev, "/meta/proj"), b"proj\n");
}

#[test]
fn names_and_lookup() {
    for name in ["xfs_v5", "xfs_v4", "xfs_v4ft"] {
        let mut dev = MemoryBackend::from_bytes(image(name).to_vec());
        let fs = Xfs::open(&mut dev).unwrap();
        // Neither "." nor ".." in any directory form.
        for dir in ["/", "/sf", "/blockdir", "/leafdir", "/d1/d2"] {
            let l = fs.list_path(&mut dev, dir).unwrap();
            assert!(
                l.iter().all(|e| e.name != "." && e.name != ".."),
                "{name} {dir}"
            );
        }
        // ".." resolves in shortform and block-based directories alike.
        let ino = |fs: &Xfs, dev: &mut MemoryBackend, p: &str| fs.stat_path(dev, p).unwrap().ino;
        assert_eq!(ino(&fs, &mut dev, "/sf/sub/.."), ino(&fs, &mut dev, "/sf"));
        assert_eq!(ino(&fs, &mut dev, "/sf/.."), ino(&fs, &mut dev, "/"));
        assert_eq!(ino(&fs, &mut dev, "/leafdir/.."), ino(&fs, &mut dev, "/"));
        assert_eq!(
            ino(&fs, &mut dev, "/./d1//d2/../d2/d3"),
            ino(&fs, &mut dev, "/d1/d2/d3")
        );
        // A non-UTF-8 name is listed lossily and opens by that spelling;
        // the rest of the directory is unaffected.
        let bad = "bad\u{fffd}\u{fffd}name";
        let l = fs.list_path(&mut dev, "/sf").unwrap();
        assert_eq!(l.len(), 5, "{name}");
        assert!(l.iter().any(|e| e.name == bad));
        assert_eq!(
            read_all(&fs, &mut dev, &format!("/sf/{bad}")),
            b"non-utf8\n"
        );
        // 255-byte name, deep path.
        let long = format!("/{}", "n".repeat(255));
        assert_eq!(read_all(&fs, &mut dev, &long), b"long name\n");
        assert_eq!(read_all(&fs, &mut dev, "/d1/d2/d3/d4/d5/f"), b"deep\n");
        // Misses and type errors are errors, not panics.
        assert!(fs.stat_path(&mut dev, "/nope").is_err());
        assert!(fs.stat_path(&mut dev, "/leafdir/nope").is_err());
        assert!(fs.list_path(&mut dev, "/small.txt").is_err());
        assert!(fs.open_file_reader(&mut dev, "/sf").is_err());
        assert!(fs.read_symlink(&mut dev, "/small.txt").is_err());
        assert!(fs.open_file_reader(&mut dev, "/special/chr").is_err());
    }
}

#[test]
fn xattr_values_and_namespaces() {
    for name in ["xfs_v5", "xfs_v4", "xfs_v4ft"] {
        let mut dev = MemoryBackend::from_bytes(image(name).to_vec());
        let mut fs = Xfs::open(&mut dev).unwrap();
        let get = |fs: &mut Xfs, dev: &mut MemoryBackend, p: &str| -> BTreeMap<String, Vec<u8>> {
            fs.list_xattrs(dev, Path::new(p))
                .unwrap()
                .into_iter()
                .map(|x| (x.name, x.value))
                .collect()
        };
        let short = get(&mut fs, &mut dev, "/attrs/short");
        assert_eq!(short.len(), 4, "{name}");
        assert_eq!(short["user.a"], b"1");
        assert_eq!(short["trusted.t"], b"two");
        assert_eq!(short["security.s"], b"three");
        assert_eq!(short["user.empty"], b"");
        // Remote values, v4 (bare) and v5 (per-block header) layouts.
        let remote = get(&mut fs, &mut dev, "/attrs/remote");
        assert_eq!(remote.len(), 4, "{name}");
        assert_eq!(remote["user.small"], b"tiny");
        assert_eq!(remote["user.big3k"], pat(77, 3000), "{name}");
        assert_eq!(remote["trusted.big60k"], pat(78, 60000), "{name}");
        assert_eq!(remote["user.max"], pat(79, 65536), "{name}");
        // On a directory, on a symlink (not its target), and none.
        assert_eq!(
            get(&mut fs, &mut dev, "/sf")["user.dirattr"],
            b"on a directory"
        );
        assert_eq!(
            get(&mut fs, &mut dev, "/attrs/symlink")["trusted.onlink"],
            b"link attr"
        );
        assert!(get(&mut fs, &mut dev, "/small.txt").is_empty());
        assert!(get(&mut fs, &mut dev, "/links/remote").is_empty());
    }
}

#[test]
fn filesystem_trait_surface() {
    let mut dev = MemoryBackend::from_bytes(image("xfs_v4ft").to_vec());
    let mut fs = Xfs::open(&mut dev).unwrap();
    let fs: &mut dyn Filesystem = &mut fs;
    let names: BTreeSet<String> = fs
        .list(&mut dev, Path::new("/sf"))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.contains("link") && names.contains("sub") && !names.contains(".."));
    assert_eq!(
        fs.read_symlink(&mut dev, Path::new("/sf/link")).unwrap(),
        Path::new("../small.txt")
    );
    let mut s = String::new();
    fs.read_file(&mut dev, Path::new("/small.txt"))
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "hello xfs\n");
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(st.block_size, 4096);
    assert!(st.blocks_free > 0 && st.blocks_free < st.blocks && st.inodes_free < st.inodes);
    assert_eq!(
        fs.list_xattrs(&mut dev, Path::new("/attrs/short"))
            .unwrap()
            .len(),
        4
    );
}

#[test]
fn realtime_file_is_refused_not_the_volume() {
    let mut dev = MemoryBackend::from_bytes(image("xfs_rt").to_vec());
    let mut fs = Xfs::open(&mut dev).unwrap();
    assert_ne!(fs.superblock().rblocks, 0);
    let names: BTreeSet<String> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(
        names,
        ["dir", "normal.txt", "realtime.bin"]
            .map(String::from)
            .into()
    );
    assert_eq!(
        read_all(&fs, &mut dev, "/normal.txt"),
        b"on the data device\n"
    );
    assert_eq!(read_all(&fs, &mut dev, "/dir/nested.txt"), b"nested\n");
    // The realtime file has attributes but no readable data here.
    let st = fs.stat_path(&mut dev, "/realtime.bin").unwrap();
    assert!(st.realtime);
    assert_eq!(st.size, 20000);
    assert!(!fs.stat_path(&mut dev, "/normal.txt").unwrap().realtime);
    assert_eq!(
        fs.getattr(&mut dev, Path::new("/realtime.bin"))
            .unwrap()
            .size,
        20000
    );
    match fs.open_file_reader(&mut dev, "/realtime.bin") {
        Err(fstool::Error::Unsupported(msg)) => assert!(msg.contains("realtime"), "{msg}"),
        Err(e) => panic!("expected Unsupported, got {e}"),
        Ok(_) => panic!("realtime file opened"),
    }
}

#[test]
fn probe_rejects_foreign_and_short_data() {
    assert!(!xfs::probe(&mut MemoryBackend::new(100)).unwrap());
    assert!(!xfs::probe(&mut MemoryBackend::new(1 << 20)).unwrap());
    let mut junk = vec![0x5au8; 4096];
    assert!(!xfs::probe(&mut MemoryBackend::from_bytes(junk.clone())).unwrap());
    junk[..4].copy_from_slice(b"XFSB");
    let mut dev = MemoryBackend::from_bytes(junk);
    assert!(xfs::probe(&mut dev).unwrap());
    assert!(Xfs::open(&mut dev).is_err());
}

// -------------------------------------------------------------- robustness

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Walk as much of the volume as a consumer would, bounded so that a
/// damaged image cannot make the walk itself run away. Returns how many
/// calls succeeded; every result may be `Ok` or `Err`.
fn walk(dev: &mut dyn BlockDevice, read_data: bool) -> usize {
    let Ok(true) = xfs::probe(dev) else { return 0 };
    let Ok(mut fs) = Xfs::open(dev) else { return 0 };
    let mut ok = usize::from(fs.statfs(dev).is_ok());
    let mut stack = vec![("/".to_string(), 0usize)];
    let mut visited = 0usize;
    let mut buf = vec![0u8; 65536];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs.list_path(dev, &dir) else {
            continue;
        };
        ok += 1;
        // Big directories: every entry was decoded; stat a sample.
        let step = (entries.len() / 24).max(1);
        for e in entries.iter().step_by(step) {
            visited += 1;
            if visited > 4000 {
                return ok;
            }
            let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            let Ok(a) = fs.getattr(dev, Path::new(&path)) else {
                continue;
            };
            ok += 1;
            ok += usize::from(fs.stat_path(dev, &path).is_ok());
            ok += usize::from(fs.xattrs(dev, &path).is_ok());
            match a.kind {
                EntryKind::Dir if depth < 8 => stack.push((path, depth + 1)),
                EntryKind::Symlink => ok += usize::from(fs.read_symlink(dev, &path).is_ok()),
                EntryKind::Regular if read_data => {
                    if let Ok(mut r) = fs.open_file_reader(dev, &path) {
                        // A damaged size can be astronomically large.
                        let mut left = 4usize << 20;
                        while left > 0 {
                            match r.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => left = left.saturating_sub(n),
                            }
                        }
                        let _ = r.seek(SeekFrom::End(-1));
                        let _ = r.read(&mut buf[..8]);
                        ok += 1;
                    }
                }
                _ => {}
            }
        }
    }
    ok
}

/// Byte ranges the reader touches for metadata (a walk that opens no file
/// data), merged.
fn metadata_ranges(base: &Arc<Vec<u8>>) -> Vec<(u64, u64)> {
    let mut dev = Overlay::new(base.clone());
    dev.log = Some(Vec::new());
    assert!(walk(&mut dev, false) > 5);
    let mut log = dev.log.take().unwrap();
    log.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (off, len) in log {
        let end = off + u64::from(len);
        match merged.last_mut() {
            Some(last) if off <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((off, end)),
        }
    }
    merged
}

fn fuzz_image(name: &str, seed: u64, rounds: usize) {
    let base = image(name);
    let ranges = metadata_ranges(&base);
    let total: u64 = ranges.iter().map(|r| r.1 - r.0).sum();
    let mut rng = Rng(seed);
    let pick = |rng: &mut Rng| -> u64 {
        let mut at = rng.next() % total;
        for &(start, end) in &ranges {
            if at < end - start {
                return start + at;
            }
            at -= end - start;
        }
        unreachable!()
    };
    let clean = walk(&mut Overlay::new(base.clone()), true);
    let mut survived = 0usize;
    for round in 0..rounds {
        let mut dev = Overlay::new(base.clone());
        let off = pick(&mut rng);
        match round % 4 {
            // One bit.
            0 => dev
                .patches
                .push((off, base[off as usize] ^ (1 << (rng.next() % 8)))),
            // One random byte.
            1 => dev.patches.push((off, rng.next() as u8)),
            // A field of all ones / all zeros: counts, offsets, lengths.
            2 | 3 => {
                let fill = if round % 4 == 2 { 0xff } else { 0 };
                for i in 0..1 + rng.next() % 8 {
                    dev.patches.push((off + i, fill));
                }
            }
            _ => unreachable!(),
        }
        // A handful of scattered hits on top, every other round.
        if round % 2 == 1 {
            for _ in 0..6 {
                let off = pick(&mut rng);
                dev.patches.push((off, rng.next() as u8));
            }
        }
        dev.patches.retain(|p| p.0 < dev.len);
        survived += walk(&mut dev, true);
    }
    // The damage is local: most of every walk still succeeds.
    assert!(
        survived > rounds * clean / 4,
        "{name}: {survived} of {}",
        rounds * clean
    );
}

#[test]
fn corrupted_metadata_never_panics_v5() {
    fuzz_image("xfs_v5", 0x1234_5678_9abc_def1, 600);
}

#[test]
fn corrupted_metadata_never_panics_v4() {
    fuzz_image("xfs_v4", 0x0fed_cba9_8765_4321, 600);
}

#[test]
fn corrupted_metadata_never_panics_v4_ftype() {
    fuzz_image("xfs_v4ft", 0x5555_aaaa_1234_4321, 1000);
}

#[test]
fn truncated_images_never_panic() {
    for name in ["xfs_v5", "xfs_v4", "xfs_v4ft", "xfs_rt"] {
        let base = image(name);
        let len = base.len() as u64;
        let mut cuts: Vec<u64> = vec![0, 1, 3, 4, 100, 263, 264, 511, 512, 513, 4095, 4096, 65536];
        // Around each end of the first metadata ranges, then evenly spread.
        for (start, end) in metadata_ranges(&base).into_iter().take(12) {
            cuts.extend([start, start + 1, end.saturating_sub(1), end]);
        }
        cuts.extend((1..40).map(|i| len / 40 * i + 77));
        for cut in cuts {
            let mut dev = Overlay::new(base.clone());
            dev.len = cut.min(len);
            walk(&mut dev, true);
        }
    }
}
