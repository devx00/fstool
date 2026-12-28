//! WIM reader tests against images written by wimlib.
//!
//! Fixtures: wimlib-imagex 1.14.4-1.1+b3 (Debian trixie `wimtools`), with
//! ntfs-3g 2022.10.3 for the NTFS volume, in a `--privileged`
//! `debian:trixie-slim` container (Linux 6.8, aarch64). The source trees
//! are produced by a generator that `expected_small`/`expected_full` below
//! mirror byte for byte (xorshift64 streams; `gen.py full|small|ntfs DIR`).
//! `W` stands for `wimlib-imagex capture --no-acls`; `full`/`small` are the
//! trees, with `touch -d @1700000000 hello.txt`:
//!
//! ```text
//! W full wim_none.wim none --compress=none
//! W full wim_xpress.wim xpress --compress=xpress
//! W full wim_xpress_4k.wim x4k --compress=xpress --chunk-size=4096
//! W full wim_xpress_64k.wim x64k --compress=xpress --chunk-size=64K
//! W full wim_lzx.wim lzx --compress=lzx
//! W full wim_lzx_64k.wim l64k --compress=lzx --chunk-size=64K
//! W full wim_lzx_2m.wim l2m --compress=lzx:100 --chunk-size=2M
//! W full wim_lzx_fast.wim lfast --compress=lzx:20
//! W full wim_lzms.wim lzms --compress=lzms
//! W full wim_lzms_32k.wim lzms32k --compress=lzms --chunk-size=32K
//! W full wim_solid.esd solid --solid
//! W full wim_solid_32k.esd solid32k --solid --solid-chunk-size=32K
//! W full wim_solid_lzx.wim solidlzx --solid --solid-compress=lzx --solid-chunk-size=64K
//! W full wim_solid_xpress.wim solidxp --solid --solid-compress=xpress --solid-chunk-size=64K
//! W full wim_pipable.wim pipable --pipable --compress=lzx
//! W small wim_pipable_none.wim "pipable none" --pipable --compress=none
//! W small wim_multi.wim first "The first image" --compress=xpress --check
//!   echo "only in the second image" > small/second.txt
//!   echo "Hello again!" > small/hello.txt
//! wimlib-imagex append --no-acls small wim_multi.wim "second <&> image" \
//!     "Second description" --check
//! W full tosplit.wim split --compress=xpress
//! wimlib-imagex split tosplit.wim wim_split.swm 0.02
//!   (unix = small tree) chown 1000:2000 hello.txt; chmod 0640 hello.txt
//!   mknod chr c 4 5; mknod blk b 8 1; mkfifo fifo; mkdir sticky
//!   chmod 1777 sticky; setfattr -n user.fstool -v "xattr value" hello.txt
//!   setfattr -n user.empty dir
//! wimlib-imagex capture unix wim_unix.wim unix --unix-data --compress=lzx
//!   truncate -s 4M ntfs.img; mkntfs -F -q -L FSTOOL ntfs.img
//!   ntfs-3g -o streams_interface=xattr ntfs.img n; gen.py ntfs n; umount n
//!   (gen.py sets the streams through user.* xattrs and the DOS name,
//!   attributes, object id and reparse points through system.ntfs_*)
//! wimlib-imagex capture ntfs.img wim_ntfs.wim ntfs --compress=xpress
//! ```
//!
//! Hand-made: the encrypted ESD is `wim_solid.esd` with its XML replaced
//! at run time (no tool produces encrypted ESDs).

#![cfg(feature = "wim")]

use fstool::Error;
use fstool::block::{BlockDevice, MemoryBackend};
use fstool::fs::wim::{self, Compression, Integrity, Options, Wim, xattr_keys};
use fstool::fs::{EntryKind, Filesystem};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

// ---- the source trees, mirrored from the generator --------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15))
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    (0..n).map(|_| (r.next() >> 24) as u8).collect()
}

const WORDS: [&str; 16] = [
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet",
    "kilo", "lima", "mike", "november", "oscar", "papa",
];

fn text(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut out = Vec::new();
    while out.len() < n {
        let x = r.next();
        out.extend_from_slice(WORDS[((x >> 20) & 15) as usize].as_bytes());
        out.push(if (x >> 40) & 7 == 0 { b'\n' } else { b' ' });
    }
    out.truncate(n);
    out
}

/// Synthetic x86 code: relative calls and RIP-relative operands that keep
/// hitting the same few targets, which is what the LZX and LZMS address
/// filters look for.
fn x86(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut out: Vec<u8> = Vec::new();
    let targets: Vec<usize> = (1..9).map(|i| i * n / 9).collect();
    while out.len() < n - 16 {
        let x = r.next();
        for i in 0..2 + ((x >> 8) & 7) {
            out.push(((x >> (16 + i * 4)) & 3) as u8);
        }
        let kind = (x >> 60) & 3;
        let pos = out.len();
        let t = targets[((x >> 50) & 7) as usize];
        let op: &[u8] = match kind {
            0 | 1 => b"\xe8",
            2 => b"\x48\x8d\x05",
            _ => b"\xff\x15",
        };
        let rel = (t as i64 - (pos + op.len() + 4) as i64) as u32;
        out.extend_from_slice(op);
        out.extend_from_slice(&rel.to_le_bytes());
    }
    out.resize(n, 0);
    out
}

#[derive(Debug, Clone, PartialEq)]
enum Expect {
    Dir,
    File(Vec<u8>),
    Link(String),
}

type Tree = BTreeMap<String, Expect>;

fn long_name() -> String {
    format!("L{}ng.x", "o".repeat(250))
}

const UNICODE_NAME: &str = "ünï©ødé-名前.txt";

fn expected_small(links: bool) -> Tree {
    let mut t = Tree::new();
    let mut file = |p: &str, d: Vec<u8>| {
        t.insert(p.to_owned(), Expect::File(d));
    };
    file("hello.txt", b"Hello, WIM!\n".to_vec());
    file("empty", Vec::new());
    file("dir/sub/deep/file.txt", text(3000, 5));
    file(&format!("dir/{}", long_name()), b"long name\n".to_vec());
    file(&format!("dir/{UNICODE_NAME}"), b"unicode\n".to_vec());
    file("hl1", text(2000, 6));
    file("hl2", text(2000, 6));
    for d in ["dir", "dir/sub", "dir/sub/deep"] {
        t.insert(d.to_owned(), Expect::Dir);
    }
    if links {
        t.insert("link".into(), Expect::Link("hello.txt".into()));
        t.insert("abs".into(), Expect::Link("/abs/target/path".into()));
        t.insert("dir/up".into(), Expect::Link("../hello.txt".into()));
    }
    t
}

fn expected_full() -> Tree {
    let mut t = expected_small(true);
    let a = text(34000, 1);
    let big = [&a[..], &text(2000, 2), &a, &text(2000, 10), &a].concat();
    t.insert("big.bin".into(), Expect::File(big));
    t.insert("random.bin".into(), Expect::File(random(3000, 3)));
    t.insert("x86.bin".into(), Expect::File(x86(16000, 4)));
    let mixed = [random(2000, 7), text(12000, 8), random(2000, 9)].concat();
    t.insert("mixed.bin".into(), Expect::File(mixed));
    let mut zeros = vec![0u8; 40000];
    zeros.extend_from_slice(b"tail");
    t.insert("zeros.bin".into(), Expect::File(zeros));
    t.insert("many".into(), Expect::Dir);
    for i in 0..120 {
        t.insert(
            format!("many/f{i:03}"),
            Expect::File(format!("file {i:03}\n").into_bytes()),
        );
    }
    t
}

// ---- helpers -----------------------------------------------------------

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn mem(bytes: Vec<u8>) -> MemoryBackend {
    MemoryBackend::from_bytes(bytes)
}

fn read_all(w: &mut Wim, dev: &mut dyn BlockDevice, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    w.open_file_reader(dev, path)
        .unwrap_or_else(|e| panic!("open {path}: {e}"))
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("read {path}: {e}"));
    out
}

/// Everything under `root`, as the reader reports it.
fn actual_tree(w: &mut Wim, dev: &mut dyn BlockDevice, root: &str) -> Tree {
    let mut out = Tree::new();
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        let dir = format!("{root}/{rel}");
        for e in w.list_path(dev, &dir).unwrap() {
            let child = if rel.is_empty() {
                e.name.clone()
            } else {
                format!("{rel}/{}", e.name)
            };
            let full = format!("{root}/{child}");
            let attrs = w.lookup(dev, &full).unwrap().attrs;
            assert_eq!(attrs.kind, e.kind, "{full}");
            let value = match e.kind {
                EntryKind::Dir => {
                    stack.push(child.clone());
                    Expect::Dir
                }
                EntryKind::Regular => {
                    let data = read_all(w, dev, &full);
                    assert_eq!(attrs.size, data.len() as u64, "{full}");
                    assert_eq!(e.size, data.len() as u64, "{full}");
                    assert!(w.verify_file(dev, &full).unwrap(), "{full}");
                    Expect::File(data)
                }
                EntryKind::Symlink => {
                    let target = w.read_symlink(dev, &full).unwrap();
                    assert_eq!(attrs.size, target.len() as u64, "{full}");
                    Expect::Link(target)
                }
                other => panic!("{full}: unexpected kind {other:?}"),
            };
            out.insert(child, value);
        }
    }
    out
}

fn assert_tree(w: &mut Wim, dev: &mut dyn BlockDevice, root: &str, want: &Tree) {
    let got = actual_tree(w, dev, root);
    let names = |t: &Tree| t.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(&got), names(want), "names under {root}");
    for (path, value) in want {
        assert!(got[path] == *value, "content of {root}/{path} differs");
    }
}

/// Seeks and short reads against the known contents.
fn assert_seeks(w: &mut Wim, dev: &mut dyn BlockDevice, path: &str, want: &[u8]) {
    let mut r = w.open_file_reader(dev, path).unwrap();
    let len = want.len() as u64;
    assert_eq!(fstool::fs::FileReadHandle::len(&r), len);
    let mut rng = Rng::new(99);
    for _ in 0..40 {
        let at = rng.next() % len;
        let n = (rng.next() % 5000).min(len - at) as usize;
        r.seek(SeekFrom::Start(at)).unwrap();
        let mut buf = vec![0u8; n];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(
            buf,
            want[at as usize..at as usize + n],
            "{path} at {at}+{n}"
        );
    }
    assert_eq!(r.seek(SeekFrom::End(-4)).unwrap(), len - 4);
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, want[want.len() - 4..]);
    assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 0);
}

fn check_full(name: &str, compression: Compression, chunk_size: u32, solid: bool, pipable: bool) {
    let mut dev = mem(fixture(name));
    assert!(wim::probe(&mut dev).unwrap(), "{name}");
    let mut w = wim::open(&mut dev).unwrap_or_else(|e| panic!("{name}: {e}"));
    let info = w.info().clone();
    assert_eq!(info.compression, compression, "{name}");
    if !solid {
        assert_eq!(info.chunk_size, chunk_size, "{name}");
    }
    assert_eq!(info.solid, solid, "{name}");
    let new_version = solid || compression == Compression::Lzms;
    assert_eq!(
        info.version,
        if new_version { 0xe00 } else { 0x10d00 },
        "{name}"
    );
    assert_eq!(info.pipable, pipable, "{name}");
    assert_eq!(
        (info.image_count, info.part_number, info.total_parts),
        (1, 1, 1)
    );
    assert!(!info.encrypted && !info.has_integrity_table);

    let want = expected_full();
    let top = w.list_path(&mut dev, "/").unwrap();
    assert_eq!(top.len(), 1);
    assert_eq!((top[0].name.as_str(), top[0].kind), ("1", EntryKind::Dir));
    assert_tree(&mut w, &mut dev, "/1", &want);
    for f in ["big.bin", "mixed.bin", "x86.bin", "zeros.bin"] {
        let Expect::File(data) = &want[f] else {
            unreachable!()
        };
        assert_seeks(&mut w, &mut dev, &format!("/1/{f}"), data);
    }
    let report = w.verify_blobs(&mut dev).unwrap();
    assert!(report.corrupt.is_empty(), "{name}: {report:?}");
    assert!(report.blobs > 120, "{name}: {report:?}");
    assert_eq!(w.verify_integrity(&mut dev).unwrap(), Integrity::Absent);

    let stats = w.stats();
    assert_eq!(stats.block_size, 4096);
    assert_eq!(stats.blocks_free, 0);
    assert_eq!(stats.inodes, 140, "{name}: files + directories per the XML");
    assert!(stats.blocks >= 100_000 / 4096, "{name}");

    // The same image as the root.
    let mut dev = mem(fixture(name));
    let options = Options {
        image: Some(1),
        ..Options::default()
    };
    let mut w = wim::open_with(&mut dev, options).unwrap();
    assert_tree(&mut w, &mut dev, "", &want);
}

// ---- compression formats and chunk sizes -------------------------------

#[test]
fn stored() {
    check_full("wim_none.wim", Compression::None, 0, false, false);
}

#[test]
fn xpress() {
    check_full("wim_xpress.wim", Compression::Xpress, 32768, false, false);
    check_full("wim_xpress_4k.wim", Compression::Xpress, 4096, false, false);
    check_full(
        "wim_xpress_64k.wim",
        Compression::Xpress,
        65536,
        false,
        false,
    );
}

#[test]
fn lzx() {
    check_full("wim_lzx.wim", Compression::Lzx, 32768, false, false);
    check_full("wim_lzx_64k.wim", Compression::Lzx, 65536, false, false);
    check_full("wim_lzx_2m.wim", Compression::Lzx, 2 << 20, false, false);
    check_full("wim_lzx_fast.wim", Compression::Lzx, 32768, false, false);
}

#[test]
fn lzms() {
    check_full("wim_lzms.wim", Compression::Lzms, 131072, false, false);
    check_full("wim_lzms_32k.wim", Compression::Lzms, 32768, false, false);
}

#[test]
fn solid() {
    check_full("wim_solid.esd", Compression::Lzms, 0, true, false);
    check_full("wim_solid_32k.esd", Compression::Lzms, 0, true, false);
    check_full("wim_solid_lzx.wim", Compression::Lzms, 0, true, false);
    check_full("wim_solid_xpress.wim", Compression::Lzms, 0, true, false);
}

#[test]
fn pipable() {
    check_full("wim_pipable.wim", Compression::Lzx, 32768, false, true);
    let mut dev = mem(fixture("wim_pipable_none.wim"));
    let mut w = wim::open(&mut dev).unwrap();
    assert!(w.info().pipable);
    assert_eq!(w.images()[0].name, "pipable none");
    assert_tree(&mut w, &mut dev, "/1", &expected_small(true));
    // Without its trailing header a pipable WIM is unusable.
    let mut bytes = fixture("wim_pipable.wim");
    bytes.truncate(bytes.len() - 100);
    assert!(wim::open(&mut mem(bytes)).is_err());
}

// ---- metadata -----------------------------------------------------------

#[test]
fn metadata_of_a_unix_capture_without_unix_data() {
    let mut dev = mem(fixture("wim_lzx.wim"));
    let mut w = wim::open(&mut dev).unwrap();
    assert_eq!(w.images()[0].name, "lzx");
    assert_eq!(w.images()[0].index, 1);
    assert_eq!(w.images()[0].file_count + w.images()[0].dir_count, 140);
    assert!(w.xml().starts_with("<WIM>"));

    let hello = w.lookup(&mut dev, "/1/hello.txt").unwrap();
    assert_eq!(hello.attrs.mtime, 1_700_000_000);
    assert_eq!(hello.attrs.ctime, 1_700_000_000);
    assert_eq!(hello.attrs.mode, 0o644);
    assert_eq!(
        (hello.attrs.uid, hello.attrs.gid, hello.attrs.rdev),
        (0, 0, 0)
    );
    assert_eq!(hello.attrs.nlink, 1);
    assert_eq!(hello.attrs.blocks, 1);
    assert_eq!(hello.image, 1);
    assert_eq!(
        hello.last_write_time,
        (1_700_000_000 + 11_644_473_600) * 10_000_000
    );

    // Hard links share an inode and count their names.
    let a = w.lookup(&mut dev, "/1/hl1").unwrap().attrs;
    let b = w.lookup(&mut dev, "/1/hl2").unwrap().attrs;
    assert_eq!((a.nlink, b.nlink), (2, 2));
    assert_eq!(a.inode, b.inode);
    assert_ne!(a.inode, hello.attrs.inode);
    assert_ne!(a.inode, 0);

    // Directories: "." + ".." + subdirectories.
    let root = w.lookup(&mut dev, "/1").unwrap().attrs;
    assert_eq!(root.kind, EntryKind::Dir);
    assert_eq!(root.nlink, 4);
    assert_eq!(w.lookup(&mut dev, "/1/dir").unwrap().attrs.mode, 0o755);
    let top = w.lookup(&mut dev, "/").unwrap();
    assert_eq!(
        (top.attrs.kind, top.attrs.inode, top.image),
        (EntryKind::Dir, 1, 0)
    );

    // Listings are sorted and every inode is distinct apart from hard links.
    let many = w.list_path(&mut dev, "/1/many").unwrap();
    assert_eq!(many.len(), 120);
    assert!(many.windows(2).all(|p| p[0].name < p[1].name));
    let mut inodes: Vec<u32> = many.iter().map(|e| e.inode).collect();
    inodes.sort_unstable();
    inodes.dedup();
    assert_eq!(inodes.len(), 120);

    // Path handling.
    assert_eq!(
        read_all(&mut w, &mut dev, "1//dir/./sub/deep/file.txt/"),
        text(3000, 5)
    );
    for bad in [
        "/2",
        "/01/hello.txt",
        "/1/nope",
        "/1/hello.txt/x",
        "/1/dir/../hello.txt",
    ] {
        assert!(
            matches!(w.lookup(&mut dev, bad), Err(Error::InvalidArgument(_))),
            "{bad}"
        );
    }
    assert!(w.open_file_reader(&mut dev, "/1/dir").is_err());
    assert!(w.open_file_reader(&mut dev, "/1/link").is_err());
    assert!(w.read_symlink(&mut dev, "/1/hello.txt").is_err());
    assert!(w.list_path(&mut dev, "/1/hello.txt").is_err());

    // Windows metadata of a plain file.
    let x = w.xattrs(&mut dev, "/1/hello.txt").unwrap();
    let get = |k: &str| x.iter().find(|p| p.name == k).map(|p| p.value.clone());
    assert_eq!(get(xattr_keys::DOS_ATTRS).unwrap(), 0x80u32.to_le_bytes());
    let times = get(xattr_keys::TIMES_RAW).unwrap();
    assert_eq!(times.len(), 32);
    assert_eq!(times[8..16], hello.last_write_time.to_le_bytes());
    assert!(get(xattr_keys::SECURITY).is_none());
    // A symlink carries its reparse buffer.
    let x = w.xattrs(&mut dev, "/1/link").unwrap();
    let rp = &x
        .iter()
        .find(|p| p.name == xattr_keys::REPARSE)
        .unwrap()
        .value;
    assert_eq!(rp[..4], 0xa000_000cu32.to_le_bytes());
    assert_eq!(
        usize::from(u16::from_le_bytes([rp[4], rp[5]])),
        rp.len() - 8
    );
}

#[test]
fn filesystem_trait() {
    let mut dev = mem(fixture("wim_xpress.wim"));
    let mut w = wim::open(&mut dev).unwrap();
    let fs: &mut dyn Filesystem = &mut w;
    let names: Vec<String> = fs
        .list(&mut dev, Path::new("/1/dir/sub"))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["deep"]);
    let mut data = Vec::new();
    fs.read_file(&mut dev, Path::new("/1/hello.txt"))
        .unwrap()
        .read_to_end(&mut data)
        .unwrap();
    assert_eq!(data, b"Hello, WIM!\n");
    let mut h = fs
        .open_file_ro(&mut dev, Path::new("/1/zeros.bin"))
        .unwrap();
    assert_eq!(h.len(), 40004);
    h.seek(SeekFrom::Start(39998)).unwrap();
    let mut tail = Vec::new();
    h.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"\0\0tail");
    drop(h);
    assert_eq!(
        fs.read_symlink(&mut dev, Path::new("/1/dir/up")).unwrap(),
        Path::new("../hello.txt")
    );
    assert_eq!(fs.getattr(&mut dev, Path::new("/1/empty")).unwrap().size, 0);
    assert!(fs.statfs(&mut dev).unwrap().blocks > 0);
    assert!(
        fs.list_xattrs(&mut dev, Path::new("/1/hello.txt"))
            .unwrap()
            .iter()
            .any(|p| p.name == xattr_keys::DOS_ATTRS)
    );
    assert!(matches!(
        fs.remove(&mut dev, Path::new("/1/hello.txt")),
        Err(Error::Immutable { kind: "wim", .. })
    ));
}

#[test]
fn unix_data() {
    let mut dev = mem(fixture("wim_unix.wim"));
    let mut w = wim::open(&mut dev).unwrap();
    let hello = w.lookup(&mut dev, "/1/hello.txt").unwrap().attrs;
    assert_eq!((hello.mode, hello.uid, hello.gid), (0o640, 1000, 2000));
    assert_eq!(hello.mtime, 1_700_000_000);
    let chr = w.lookup(&mut dev, "/1/chr").unwrap().attrs;
    assert_eq!((chr.kind, chr.rdev), (EntryKind::Char, 4 << 8 | 5));
    let blk = w.lookup(&mut dev, "/1/blk").unwrap().attrs;
    assert_eq!((blk.kind, blk.rdev), (EntryKind::Block, 8 << 8 | 1));
    let fifo = w.lookup(&mut dev, "/1/fifo").unwrap().attrs;
    assert_eq!((fifo.kind, fifo.rdev), (EntryKind::Fifo, 0));
    let sticky = w.lookup(&mut dev, "/1/sticky").unwrap().attrs;
    assert_eq!((sticky.kind, sticky.mode), (EntryKind::Dir, 0o1777));
    let link = w.lookup(&mut dev, "/1/link").unwrap().attrs;
    assert_eq!((link.kind, link.mode), (EntryKind::Symlink, 0o777));
    assert_eq!(w.read_symlink(&mut dev, "/1/link").unwrap(), "hello.txt");
    let kinds: BTreeMap<String, EntryKind> = w
        .list_path(&mut dev, "/1")
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.kind))
        .collect();
    assert_eq!(kinds["chr"], EntryKind::Char);
    assert_eq!(kinds["fifo"], EntryKind::Fifo);

    let x = w.xattrs(&mut dev, "/1/hello.txt").unwrap();
    let v = &x.iter().find(|p| p.name == "user.fstool").unwrap().value;
    assert_eq!(v, b"xattr value");
    let x = w.xattrs(&mut dev, "/1/dir").unwrap();
    assert!(
        x.iter()
            .any(|p| p.name == "user.empty" && p.value.is_empty())
    );
    assert_eq!(read_all(&mut w, &mut dev, "/1/hl2"), text(2000, 6));
}

#[test]
fn ntfs_capture() {
    let mut dev = mem(fixture("wim_ntfs.wim"));
    let mut w = wim::open(&mut dev).unwrap();
    let mut want = expected_small(false);
    want.insert("junction".into(), Expect::Link("/dir/sub".into()));
    want.insert(
        "winlink".into(),
        Expect::Link("dir/sub/deep/file.txt".into()),
    );
    want.insert("winabs".into(), Expect::Link("/hello.txt".into()));
    assert_tree(&mut w, &mut dev, "/1", &want);

    // Alternate data streams, as streams and as xattrs.
    let streams = w.streams(&mut dev, "/1/hello.txt").unwrap();
    let mut names: Vec<(&str, u64)> = streams.iter().map(|s| (s.name.as_str(), s.size)).collect();
    names.sort_unstable();
    assert_eq!(names, [("", 12), ("big stream", 5000), ("stream1", 12)]);
    let mut data = Vec::new();
    w.open_stream_reader(&mut dev, "/1/hello.txt", "big stream")
        .unwrap()
        .read_to_end(&mut data)
        .unwrap();
    assert_eq!(data, text(5000, 11));
    assert!(
        w.open_stream_reader(&mut dev, "/1/hello.txt", "nope")
            .is_err()
    );
    let x = w.xattrs(&mut dev, "/1/hello.txt").unwrap();
    let get = |k: &str| x.iter().find(|p| p.name == k).map(|p| p.value.clone());
    assert_eq!(get("user.ntfs.ads.stream1").unwrap(), b"ads data one");
    assert_eq!(get("user.ntfs.ads.big stream").unwrap(), text(5000, 11));
    assert_eq!(get(xattr_keys::DOS_ATTRS).unwrap(), 0x21u32.to_le_bytes());
    assert_eq!(
        get(xattr_keys::OBJECT_ID).unwrap()[..16],
        (1..17).collect::<Vec<u8>>()
    );
    // Self-relative security descriptor: revision 1, SE_SELF_RELATIVE.
    let sd = get(xattr_keys::SECURITY).unwrap();
    assert_eq!(sd[0], 1);
    assert_ne!(u16::from_le_bytes([sd[2], sd[3]]) & 0x8000, 0);
    assert!(w.lookup(&mut dev, "/1/hello.txt").unwrap().security_id >= 0);
    // The read-only attribute shows in the synthesised mode.
    assert_eq!(
        w.lookup(&mut dev, "/1/hello.txt").unwrap().attrs.mode,
        0o444
    );
    assert_eq!(
        w.lookup(&mut dev, "/1/hello.txt").unwrap().attrs.mtime,
        1_700_000_000
    );

    // A stream on a directory.
    let x = w.xattrs(&mut dev, "/1/dir").unwrap();
    let v = &x
        .iter()
        .find(|p| p.name == "user.ntfs.ads.dirstream")
        .unwrap()
        .value;
    assert_eq!(v, b"stream on a directory");

    // Short name.
    let x = w
        .xattrs(&mut dev, &format!("/1/dir/{}", long_name()))
        .unwrap();
    let short = &x
        .iter()
        .find(|p| p.name == xattr_keys::SHORT_NAME)
        .unwrap()
        .value;
    let want: Vec<u8> = "LOOOOO~1.X"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(*short, want);

    // Reparse points.
    let j = w.lookup(&mut dev, "/1/junction").unwrap();
    assert_eq!(
        (j.attrs.kind, j.reparse_tag),
        (EntryKind::Symlink, 0xa000_0003)
    );
    let x = w.xattrs(&mut dev, "/1/junction").unwrap();
    let rp = &x
        .iter()
        .find(|p| p.name == xattr_keys::REPARSE)
        .unwrap()
        .value;
    assert_eq!(rp[..4], 0xa000_0003u32.to_le_bytes());
    assert_eq!(
        usize::from(u16::from_le_bytes([rp[4], rp[5]])),
        rp.len() - 8
    );
    assert_eq!(
        w.lookup(&mut dev, "/1/winlink").unwrap().reparse_tag,
        0xa000_000c
    );
}

// ---- multi-image, integrity, verification -------------------------------

#[test]
fn multi_image_and_integrity() {
    let bytes = fixture("wim_multi.wim");
    let mut dev = mem(bytes.clone());
    let mut w = wim::open(&mut dev).unwrap();
    assert_eq!(w.info().image_count, 2);
    assert!(w.info().has_integrity_table);
    let images = w.images().to_vec();
    assert_eq!(images.len(), 2);
    assert_eq!((images[0].index, images[0].name.as_str()), (1, "first"));
    assert_eq!(images[0].description, "The first image");
    assert_eq!(
        (images[1].index, images[1].name.as_str()),
        (2, "second <&> image")
    );
    assert_eq!(images[1].description, "Second description");
    assert_eq!((images[0].dir_count, images[0].file_count), (4, 10));
    assert_eq!(images[1].file_count, 11);

    let top: Vec<String> = w
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(top, ["1", "2"]);
    assert_eq!(w.lookup(&mut dev, "/").unwrap().attrs.nlink, 4);
    let first = expected_small(true);
    let mut second = first.clone();
    second.insert("hello.txt".into(), Expect::File(b"Hello again!\n".to_vec()));
    second.insert(
        "second.txt".into(),
        Expect::File(b"only in the second image\n".to_vec()),
    );
    assert_tree(&mut w, &mut dev, "/1", &first);
    assert_tree(&mut w, &mut dev, "/2", &second);
    // Inode ranges of the images do not overlap.
    let a = w.lookup(&mut dev, "/1/hl1").unwrap().attrs.inode;
    let b = w.lookup(&mut dev, "/2/hl1").unwrap().attrs.inode;
    assert_ne!(a, b);
    assert_eq!(w.verify_integrity(&mut dev).unwrap(), Integrity::Ok);
    assert!(w.verify_blobs(&mut dev).unwrap().corrupt.is_empty());

    // Image selection.
    let mut dev = mem(bytes.clone());
    let options = Options {
        image: Some(2),
        ..Options::default()
    };
    let mut w = wim::open_with(&mut dev, options).unwrap();
    assert_tree(&mut w, &mut dev, "", &second);
    let options = Options {
        image: Some(3),
        ..Options::default()
    };
    assert!(matches!(
        wim::open_with(&mut mem(bytes.clone()), options),
        Err(Error::InvalidArgument(_))
    ));

    // Damage to file data: the integrity table and the blob's SHA-1 both
    // notice, and nothing else is affected.
    let mut damaged = bytes.clone();
    damaged[300] ^= 0x40;
    let mut dev = mem(damaged);
    let mut w = wim::open(&mut dev).unwrap();
    assert_eq!(
        w.verify_integrity(&mut dev).unwrap(),
        Integrity::Corrupt { chunk: 0 }
    );
    let report = w.verify_blobs(&mut dev).unwrap();
    assert_eq!(report.corrupt.len(), 1, "{report:?}");
}

#[test]
fn corrupt_file_fails_verification() {
    // Stored data: a flipped byte reads back but no longer verifies.
    let mut bytes = fixture("wim_none.wim");
    let needle = text(34000, 1);
    let at = bytes.windows(64).position(|w| w == &needle[..64]).unwrap();
    bytes[at + 10] ^= 1;
    let mut dev = mem(bytes);
    let mut w = wim::open(&mut dev).unwrap();
    assert!(!w.verify_file(&mut dev, "/1/big.bin").unwrap());
    assert!(w.verify_file(&mut dev, "/1/hello.txt").unwrap());
    let report = w.verify_blobs(&mut dev).unwrap();
    assert_eq!(report.corrupt.len(), 1);
}

// ---- split WIMs ----------------------------------------------------------

const PARTS: [&str; 3] = ["wim_split.swm", "wim_split2.swm", "wim_split3.swm"];

fn part(i: usize) -> Box<dyn BlockDevice> {
    Box::new(mem(fixture(PARTS[i])))
}

#[test]
fn split() {
    // Part 1 with the others.
    let mut dev = mem(fixture(PARTS[0]));
    let options = Options {
        parts: vec![part(2), part(1)],
        ..Options::default()
    };
    let mut w = wim::open_with(&mut dev, options).unwrap();
    assert_eq!((w.info().part_number, w.info().total_parts), (1, 3));
    assert_tree(&mut w, &mut dev, "/1", &expected_full());
    assert!(w.verify_blobs(&mut dev).unwrap().corrupt.is_empty());

    // Any part may be the one that is opened.
    let mut dev = mem(fixture(PARTS[2]));
    let options = Options {
        parts: vec![part(1), part(0)],
        ..Options::default()
    };
    let mut w = wim::open_with(&mut dev, options).unwrap();
    assert_eq!(w.info().part_number, 3);
    assert_tree(&mut w, &mut dev, "/1", &expected_full());

    // Part 1 alone lists everything; data in the missing parts is refused.
    let mut dev = mem(fixture(PARTS[0]));
    let mut w = wim::open(&mut dev).unwrap();
    let names = actual_names(&mut w, &mut dev);
    assert_eq!(names, expected_full().keys().cloned().collect::<Vec<_>>());
    let unreadable = expected_full()
        .iter()
        .filter(|(p, v)| {
            matches!(v, Expect::File(d) if !d.is_empty())
                && w.open_file_reader(&mut dev, &format!("/1/{p}")).is_err()
        })
        .count();
    assert!(unreadable > 0);
    let err = w.open_file_reader(&mut dev, "/1/big.bin").err().unwrap();
    assert!(err.to_string().contains("split"), "{err}");

    // A later part alone has no metadata.
    let err = wim::open(&mut mem(fixture(PARTS[1]))).err().unwrap();
    assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
    assert!(wim::probe(&mut mem(fixture(PARTS[1]))).unwrap());

    // A part of another WIM is refused.
    let options = Options {
        parts: vec![Box::new(mem(fixture("wim_xpress.wim")))],
        ..Options::default()
    };
    assert!(wim::open_with(&mut mem(fixture(PARTS[0])), options).is_err());
}

fn actual_names(w: &mut Wim, dev: &mut dyn BlockDevice) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        for e in w.list_path(dev, &format!("/1/{rel}")).unwrap() {
            let child = if rel.is_empty() {
                e.name
            } else {
                format!("{rel}/{}", e.name)
            };
            if e.kind == EntryKind::Dir {
                stack.push(child.clone());
            }
            out.push(child);
        }
    }
    out.sort();
    out
}

// ---- detection and refusal -----------------------------------------------

#[test]
fn probe_rejects_foreign_data() {
    assert!(!wim::probe(&mut mem(Vec::new())).unwrap());
    assert!(!wim::probe(&mut mem(vec![0u8; 4096])).unwrap());
    assert!(!wim::probe(&mut mem(b"MSWIM\0\0\0".to_vec())).unwrap());
    let mut almost = fixture("wim_ntfs.wim");
    almost[5] = b'X';
    assert!(!wim::probe(&mut mem(almost)).unwrap());
    assert!(wim::open(&mut mem(vec![0u8; 4096])).is_err());
}

/// Replace the XML data of a WIM by appending a new document and pointing
/// the header at it.
fn with_xml(mut bytes: Vec<u8>, doc: &str) -> Vec<u8> {
    let xml: Vec<u8> = "\u{feff}"
        .encode_utf16()
        .chain(doc.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    let offset = bytes.len() as u64;
    bytes.extend_from_slice(&xml);
    bytes[72..80].copy_from_slice(&(xml.len() as u64).to_le_bytes());
    bytes[80..88].copy_from_slice(&offset.to_le_bytes());
    bytes[88..96].copy_from_slice(&(xml.len() as u64).to_le_bytes());
    bytes
}

#[test]
fn encrypted_esd_is_reported() {
    let doc = "<WIM><TOTALBYTES>1</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>secret</NAME></IMAGE>\
               <ESD><ENCRYPTED><KEY>AAAA</KEY><RANGES><RANGE OFFSET=\"208\" BYTES=\"64\"/>\
               </RANGES></ENCRYPTED></ESD></WIM>";
    let bytes = with_xml(fixture("wim_solid.esd"), doc);
    let mut dev = mem(bytes);
    assert!(wim::probe(&mut dev).unwrap());
    let err = wim::open(&mut dev).err().unwrap();
    assert!(
        matches!(&err, Error::Unsupported(m) if m.contains("encrypted")),
        "{err}"
    );
    let info = wim::inspect(&mut dev).unwrap();
    assert!(info.encrypted && info.solid);
    assert!(
        !wim::inspect(&mut mem(fixture("wim_solid.esd")))
            .unwrap()
            .encrypted
    );

    // The same file with an ordinary replacement document still opens.
    let plain = with_xml(
        fixture("wim_solid.esd"),
        "<WIM><IMAGE INDEX=\"1\"><NAME>n</NAME></IMAGE></WIM>",
    );
    let mut dev = mem(plain);
    let mut w = wim::open(&mut dev).unwrap();
    assert_eq!(w.images()[0].name, "n");
    assert_eq!(read_all(&mut w, &mut dev, "/1/hello.txt"), b"Hello, WIM!\n");
}

#[test]
fn chunk_size_limit_bounds_memory() {
    // The solid resource uses one 64 MiB-limited chunk; a lower limit
    // refuses it up front instead of allocating.
    let options = Options {
        max_chunk_size: 1 << 20,
        ..Options::default()
    };
    let err = wim::open_with(&mut mem(fixture("wim_solid.esd")), options)
        .err()
        .unwrap();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
    let options = Options {
        max_metadata_size: 1000,
        ..Options::default()
    };
    let mut dev = mem(fixture("wim_lzx.wim"));
    let mut w = wim::open_with(&mut dev, options).unwrap();
    assert!(matches!(
        w.list_path(&mut dev, "/1"),
        Err(Error::Unsupported(_))
    ));
}

// ---- robustness -----------------------------------------------------------

/// Touch everything reachable; errors are fine, panics and hangs are not.
fn exercise(bytes: Vec<u8>) {
    let mut dev = mem(bytes);
    let _ = wim::probe(&mut dev);
    let _ = wim::inspect(&mut dev);
    let options = Options {
        max_chunk_size: 4 << 20,
        max_metadata_size: 8 << 20,
        ..Options::default()
    };
    let Ok(mut w) = wim::open_with(&mut dev, options) else {
        return;
    };
    let _ = w.verify_integrity(&mut dev);
    let mut stack = vec![String::from("/")];
    let mut visited = 0;
    let mut buf = vec![0u8; 16 << 10];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = w.list_path(&mut dev, &dir) else {
            continue;
        };
        for e in entries {
            visited += 1;
            if visited > 2000 {
                return;
            }
            let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            let _ = w.lookup(&mut dev, &path);
            let _ = w.xattrs(&mut dev, &path);
            let _ = w.streams(&mut dev, &path);
            match e.kind {
                EntryKind::Dir => stack.push(path),
                EntryKind::Symlink => {
                    let _ = w.read_symlink(&mut dev, &path);
                }
                _ => {
                    if let Ok(mut r) = w.open_file_reader(&mut dev, &path) {
                        let mut total = 0;
                        while let Ok(n) = r.read(&mut buf) {
                            total += n;
                            if n == 0 || total > 1 << 20 {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Offset and length of the resource described by the header field at
/// `field`.
fn header_resource(bytes: &[u8], field: usize) -> (usize, usize) {
    let first = u64::from_le_bytes(bytes[field..field + 8].try_into().unwrap());
    let offset = u64::from_le_bytes(bytes[field + 8..field + 16].try_into().unwrap());
    (offset as usize, (first & 0x00ff_ffff_ffff_ffff) as usize)
}

fn mutate(name: &str, flips: usize, seed: u64) {
    let bytes = fixture(name);
    let mut rng = Rng::new(seed);
    // Truncations: around the header and spread over the file.
    let mut cuts: Vec<usize> = vec![0, 1, 7, 8, 100, 207, 208, 209, 300, bytes.len() - 1];
    cuts.extend((0..24).map(|_| (rng.next() % bytes.len() as u64) as usize));
    for cut in cuts {
        exercise(bytes[..cut.min(bytes.len())].to_vec());
    }
    // Byte flips: the header, the blob table and XML at the end, anywhere.
    let (table_at, _) = header_resource(&bytes, 48);
    for i in 0..flips {
        let mut b = bytes.clone();
        let at = match i % 3 {
            0 => rng.next() % 208,
            1 => table_at as u64 + rng.next() % (bytes.len() - table_at).max(1) as u64,
            _ => rng.next() % bytes.len() as u64,
        } as usize;
        let at = at.min(b.len() - 1);
        b[at] ^= 1 << (rng.next() % 8);
        if i % 5 == 0 {
            let other = (rng.next() % b.len() as u64) as usize;
            b[other] = rng.next() as u8;
        }
        exercise(b);
    }
}

#[test]
fn mutated_images_never_panic() {
    mutate("wim_ntfs.wim", 400, 1);
    mutate("wim_unix.wim", 400, 2);
    mutate("wim_multi.wim", 300, 3);
    mutate("wim_pipable_none.wim", 300, 4);
    mutate("wim_split.swm", 200, 5);
}

#[test]
fn mutated_compressed_data_never_panics() {
    mutate("wim_xpress.wim", 60, 6);
    mutate("wim_lzx.wim", 60, 7);
    mutate("wim_lzx_2m.wim", 40, 8);
    mutate("wim_lzms.wim", 60, 9);
    mutate("wim_solid_32k.esd", 60, 10);
    mutate("wim_solid_lzx.wim", 40, 11);
    mutate("wim_pipable.wim", 40, 12);
}

/// Flips confined to the resource data between the header and the blob
/// table: file contents (decoded without a hash check) and metadata.
fn mutate_data(name: &str, flips: usize, seed: u64) {
    let bytes = fixture(name);
    let (table_at, _) = header_resource(&bytes, 48);
    let mut rng = Rng::new(seed);
    for i in 0..flips {
        let mut b = bytes.clone();
        let at = 208 + (rng.next() % (table_at - 208) as u64) as usize;
        if i % 2 == 0 {
            b[at] ^= 1 << (rng.next() % 8);
        } else {
            b[at] = rng.next() as u8;
        }
        exercise(b);
    }
}

#[test]
fn mutated_resource_data_never_panics() {
    mutate_data("wim_xpress_4k.wim", 120, 21);
    mutate_data("wim_lzx.wim", 120, 22);
    mutate_data("wim_lzx_2m.wim", 80, 23);
    mutate_data("wim_lzms_32k.wim", 120, 24);
    mutate_data("wim_solid.esd", 80, 25);
    mutate_data("wim_solid_xpress.wim", 80, 26);
    mutate_data("wim_solid_lzx.wim", 80, 27);
}

/// The metadata resource is protected by its SHA-1, so damage to it is
/// normally caught before parsing. With the hash zeroed in the blob table
/// (which disables the check) every flip reaches the directory parser.
#[test]
fn mutated_metadata_never_panics() {
    let mut bytes = fixture("wim_pipable_none.wim");
    let len = bytes.len();
    // In a pipable WIM the complete header is the trailing one.
    let (table_at, table_len) = header_resource(&bytes[len - 208..], 48);
    let mut meta = None;
    for e in (table_at..table_at + table_len).step_by(50) {
        if bytes[e + 7] & 0x02 != 0 {
            let offset = u64::from_le_bytes(bytes[e + 8..e + 16].try_into().unwrap()) as usize;
            let size = u64::from_le_bytes(bytes[e + 16..e + 24].try_into().unwrap()) as usize;
            bytes[e + 30..e + 50].fill(0);
            meta = Some((offset, size));
        }
    }
    let (offset, size) = meta.expect("metadata entry");
    // Still a valid image without the hash.
    let mut dev = mem(bytes.clone());
    let mut w = wim::open(&mut dev).unwrap();
    assert_tree(&mut w, &mut dev, "/1", &expected_small(true));

    let mut rng = Rng::new(77);
    for i in 0..1500 {
        let mut b = bytes.clone();
        let at = offset + (rng.next() % size as u64) as usize;
        if i % 2 == 0 {
            b[at] ^= 1 << (rng.next() % 8);
        } else {
            b[at] = rng.next() as u8;
        }
        if i % 7 == 0 {
            // A second, nearby change: lengths and offsets together.
            let near = (at + 1 + (rng.next() % 16) as usize).min(offset + size - 1);
            b[near] = rng.next() as u8;
        }
        exercise(b);
    }
}

#[test]
fn detected_and_opened_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = fstool::block::MemoryBackend::from_bytes(include_bytes!("wim_none.wim").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Wim);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "wim");
    assert!(!any.supports_mutation());
    let root = any.list(&mut dev, "/").unwrap();
    assert_eq!(root.len(), 1);
    assert_eq!(root[0].name, "1");
}
