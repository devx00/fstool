#![cfg(all(feature = "nilfs2", feature = "zstd"))]
//! NILFS2 read support against images written by the Linux kernel.
//!
//! Every fixture is produced by `tests/nilfs2_mkfixtures.sh`, run inside a
//! privileged Linux container (never on the host):
//!
//! ```text
//! docker run --rm -i --privileged ubuntu:24.04 sh -s \
//!     < tests/nilfs2_mkfixtures.sh > nilfs2_fixtures.tar
//! ```
//!
//! With `-e HOST=0` (no `--privileged` needed) it builds only the images
//! that are populated inside its qemu guest.
//!
//! Tool versions (ubuntu:24.04, aarch64):
//! - container kernel 6.8.0-100-generic, 4 KiB pages, `nilfs2.ko` from
//!   linux-modules-extra-6.8.0-100-generic (`insmod`, `rmmod` on exit);
//! - guest kernel 6.8.0-100-generic-64k, 64 KiB pages, with its own
//!   unmodified `nilfs2.ko`, booted in qemu-system-aarch64 8.2.2 (TCG) with
//!   a busybox initramfs; the images are its virtio disks;
//! - `mkfs.nilfs2`, `mkcp`, `lscp` from nilfs-utils 2.2.9 (nilfs-tools
//!   2.2.9-1); `zstd -19` (1.5.5) for the committed `.zst`;
//! - two rebuilds of nilfs-utils v2.2.9 with a one-line change each, for
//!   what the stock mkfs cannot make: `mkfs64k` (the "block size <= page
//!   size of this host" check raised to 64 KiB) and `mkfs256` (`struct
//!   nilfs_inode` padded to 256 bytes).
//!
//! Fixtures (`-B 16` blocks per segment unless noted; see the script for
//! the exact commands). Populated through a loop mount by the container
//! kernel:
//! - `nilfs2_main.img.zst`: 1 KiB blocks. Snapshot 2 (`mkcp -s`), plain
//!   checkpoint 3, snapshot 4 and the latest state hold different trees:
//!   a file behind a three-level B-tree, sparse files (one with data
//!   behind a terabyte of hole), a 255-byte name, long and short symlinks,
//!   hard links, device nodes, a FIFO, a socket, a 200-entry directory.
//! - `nilfs2_dsync.img.zst`: copied from a live mount right after
//!   `dd conv=fdatasync`, so the rewritten blocks sit in a data-only log
//!   behind the newest super root. Its expectation comes from a copy the
//!   kernel mounted, and so recovered.
//! - `nilfs2_b2048.img.zst`, `nilfs2_b4096.img.zst`: the other block sizes
//!   a 4 KiB-page kernel mounts, with a snapshot and a non-UTF-8 name.
//!
//! Populated by the 64 KiB-page guest kernel:
//! - `nilfs2_b8192.img.zst` .. `nilfs2_b65536.img.zst` (`mkfs64k`): a
//!   B-tree file, a file with holes, a snapshot, and a directory of 3000
//!   entries over several blocks, most of them removed after the snapshot.
//!   The 64 KiB image has 1200 entries in one directory block instead:
//!   that kernel silently drops directory entries past the first block at
//!   this block size (they are neither listed nor written), so no
//!   kernel-written image exercises a multi-block directory, or a record
//!   length stored as 0xffff, at 64 KiB.
//! - `nilfs2_inode256.img.zst` (`mkfs256 -B 32`): `s_inode_size` 256,
//!   `s_checkpoint_size` 320, 1 KiB blocks, with a snapshot.
//!
//! Each `nilfs2_*_expect.txt` (`.zst` for the long ones) is what the
//! kernel that wrote the image reports for it: `lscp -a`, then `statfs`
//! and one line per file (`stat`, CRC-32 of the content, link target) from
//! read-only mounts of every snapshot (`-o ro,cp=N`) and of the latest
//! state.

use fstool::block::MemoryBackend;
use fstool::compression::{Algo, decompress};
use fstool::crc::{crc32, crc32_append};
use fstool::fs::nilfs2::{self, Nilfs2, Options};
use fstool::fs::{EntryKind, Filesystem};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn image(name: &str) -> Vec<u8> {
    let packed = fixture(&format!("nilfs2_{name}.img.zst"));
    decompress(Algo::Zstd, &packed, 64 << 20).expect("fixture decompresses")
}

fn open_at(img: Vec<u8>, checkpoint: Option<u64>) -> (Nilfs2, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(nilfs2::probe(&mut dev).unwrap());
    let fs = Nilfs2::open_with(&mut dev, Options { checkpoint }).unwrap();
    (fs, dev)
}

/// One line of an expectation file: what the kernel reported for a path.
struct Expected {
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    nlink: u32,
    mtime: u32,
    ctime: u32,
    inode: u32,
    rdev: u32,
    blocks: u64,
    crc: Option<u32>,
    target: Option<String>,
}

/// One mounted state: a snapshot or the latest checkpoint.
struct State {
    snapshot: bool,
    cno: u64,
    statfs: BTreeMap<String, u64>,
    files: BTreeMap<String, Expected>,
}

/// `lscp -a` rows (number, is-snapshot, blocks, inodes) and the states.
struct Expectation {
    checkpoints: Vec<(u64, bool, u64, u64)>,
    states: Vec<State>,
}

fn expectation(name: &str) -> Expectation {
    // The long manifests of the large-block images are committed as `.zst`.
    let plain = format!("nilfs2_{name}_expect.txt");
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let raw = if tests.join(&plain).exists() {
        fixture(&plain)
    } else {
        let packed = fixture(&format!("{plain}.zst"));
        decompress(Algo::Zstd, &packed, 16 << 20).expect("manifest decompresses")
    };
    let text = String::from_utf8(raw).unwrap();
    let mut exp = Expectation {
        checkpoints: Vec::new(),
        states: Vec::new(),
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("cp ") {
            let f: Vec<&str> = rest.split(' ').collect();
            exp.checkpoints.push((
                f[0].parse().unwrap(),
                f[1] == "ss",
                f[2].parse().unwrap(),
                f[3].parse().unwrap(),
            ));
        } else if let Some(rest) = line.strip_prefix("== ") {
            let mut words = rest.split(' ');
            let snapshot = words.next() == Some("snapshot");
            let fields: BTreeMap<String, u64> = words
                .map(|w| {
                    let (k, v) = w.split_once('=').unwrap();
                    (k.to_string(), v.parse().unwrap())
                })
                .collect();
            exp.states.push(State {
                snapshot,
                cno: fields["cno"],
                statfs: fields,
                files: BTreeMap::new(),
            });
        } else {
            let (line, target) = match line.split_once('\t') {
                Some((line, target)) => (line, Some(target.to_string())),
                None => (line, None),
            };
            let f: Vec<&str> = line.splitn(13, ' ').collect();
            let dec = |i: usize| f[i].parse::<u64>().unwrap();
            let hex = |i: usize| u32::from_str_radix(f[i], 16).unwrap();
            let (major, minor) = (hex(8), hex(9));
            let entry = Expected {
                mode: hex(0),
                uid: dec(1) as u32,
                gid: dec(2) as u32,
                size: dec(3),
                nlink: dec(4) as u32,
                mtime: dec(5) as u32,
                ctime: dec(6) as u32,
                inode: dec(7) as u32,
                rdev: (major << 8) | (minor & 0xff) | ((minor & !0xff) << 12),
                blocks: dec(10),
                crc: (f[11] != "-").then(|| hex(11)),
                target,
            };
            let state = exp.states.last_mut().unwrap();
            state.files.insert(f[12].to_string(), entry);
        }
    }
    exp
}

fn kind_of(mode: u32) -> EntryKind {
    match mode & 0o170000 {
        0o100000 => EntryKind::Regular,
        0o040000 => EntryKind::Dir,
        0o120000 => EntryKind::Symlink,
        0o020000 => EntryKind::Char,
        0o060000 => EntryKind::Block,
        0o010000 => EntryKind::Fifo,
        0o140000 => EntryKind::Socket,
        other => panic!("mode {other:o}"),
    }
}

fn read_all(fs: &mut Nilfs2, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut reader = fs.open_file_reader(dev, path).unwrap();
    reader.read_to_end(&mut out).unwrap();
    out
}

/// CRC-32 of a file, streamed so sparse files need no buffer of their size.
fn crc_of(fs: &mut Nilfs2, dev: &mut MemoryBackend, path: &str) -> (u32, u64) {
    let mut reader = fs.open_file_reader(dev, path).unwrap();
    let mut buf = vec![0; 1 << 16];
    let (mut crc, mut len) = (0, 0);
    loop {
        let n = reader.read(&mut buf).unwrap();
        if n == 0 {
            return (crc, len);
        }
        crc = crc32_append(crc, &buf[..n]);
        len += n as u64;
    }
}

/// Walk the whole tree and compare every entry, in both directions, with
/// what the kernel reported. Names starting with `raw-` are not in the
/// manifest. Returns the number of entries compared.
fn check_tree(fs: &mut Nilfs2, dev: &mut MemoryBackend, state: &State) -> usize {
    let mut seen = 0;
    let mut dirs = vec![String::new()];
    while let Some(dir) = dirs.pop() {
        for entry in fs.list_path(dev, &dir).unwrap() {
            assert!(entry.name != "." && entry.name != "..");
            if entry.name.starts_with("raw-") {
                continue;
            }
            let path = if dir.is_empty() {
                entry.name.clone()
            } else {
                format!("{dir}/{}", entry.name)
            };
            let want = state
                .files
                .get(&path)
                .unwrap_or_else(|| panic!("{path}: not in the source tree"));
            seen += 1;
            let kind = kind_of(want.mode);
            assert_eq!(entry.kind, kind, "{path}");
            assert_eq!(entry.inode, want.inode, "{path}");
            let listed_size = if kind == EntryKind::Regular {
                want.size
            } else {
                0
            };
            assert_eq!(entry.size, listed_size, "{path}");

            let a = fs.getattr(dev, Path::new(&path)).unwrap();
            assert_eq!(a.kind, kind, "{path}");
            assert_eq!(u32::from(a.mode), want.mode & 0o7777, "{path} mode");
            assert_eq!((a.uid, a.gid), (want.uid, want.gid), "{path} owner");
            assert_eq!(a.size, want.size, "{path} size");
            assert_eq!(a.nlink, want.nlink, "{path} nlink");
            assert_eq!(a.mtime, want.mtime, "{path} mtime");
            assert_eq!(a.ctime, want.ctime, "{path} ctime");
            assert_eq!(a.inode, want.inode, "{path} inode");
            assert_eq!(a.rdev, want.rdev, "{path} rdev");
            assert_eq!(a.blocks, want.blocks, "{path} blocks");
            assert!(fs.list_xattrs(dev, Path::new(&path)).unwrap().is_empty());

            match kind {
                EntryKind::Dir => dirs.push(path.clone()),
                EntryKind::Symlink => {
                    let target = fs.read_symlink(dev, &path).unwrap();
                    assert_eq!(Some(target), want.target, "{path}");
                }
                EntryKind::Regular => {
                    if let Some(crc) = want.crc {
                        assert_eq!(crc_of(fs, dev, &path), (crc, want.size), "{path} content");
                    }
                }
                _ => {}
            }
            if kind != EntryKind::Regular {
                assert!(fs.open_file_reader(dev, &path).is_err(), "{path}");
            }
            if kind != EntryKind::Symlink {
                assert!(fs.read_symlink(dev, &path).is_err(), "{path}");
            }
            if kind != EntryKind::Dir {
                assert!(fs.list_path(dev, &path).is_err(), "{path}");
            }
        }
    }
    assert_eq!(seen, state.files.len(), "entries missing from the listing");
    seen
}

fn check_statfs(fs: &mut Nilfs2, dev: &mut MemoryBackend, state: &State) {
    let s = fs.statfs(dev).unwrap();
    let f = &state.statfs;
    assert_eq!(u64::from(s.block_size), f["bsize"]);
    assert_eq!(s.blocks, f["blocks"]);
    assert_eq!(s.blocks_free, f["bfree"]);
    assert_eq!(s.blocks_avail, f["bavail"]);
    assert_eq!(s.inodes, f["files"]);
    assert_eq!(s.inodes_free, f["ffree"]);
    assert_eq!(u64::from(s.name_max), f["namelen"]);
}

/// Check the checkpoint list and every recorded state of a fixture.
fn check_fixture(name: &str) -> Expectation {
    let exp = expectation(name);
    let img = image(name);
    let (mut fs, mut dev) = open_at(img.clone(), None);
    let listed: Vec<_> = fs
        .checkpoints(&mut dev)
        .unwrap()
        .iter()
        .map(|cp| (cp.number, cp.snapshot, cp.blocks, cp.inodes))
        .collect();
    assert_eq!(listed, exp.checkpoints, "{name}");
    let snapshots: Vec<u64> = fs
        .snapshots(&mut dev)
        .unwrap()
        .iter()
        .map(|c| c.number)
        .collect();
    let want: Vec<u64> = exp
        .states
        .iter()
        .filter(|s| s.snapshot)
        .map(|s| s.cno)
        .collect();
    assert_eq!(snapshots, want, "{name}");

    for state in &exp.states {
        let checkpoint = state.snapshot.then_some(state.cno);
        let (mut fs, mut dev) = open_at(img.clone(), checkpoint);
        assert_eq!(fs.checkpoint_info().number, state.cno, "{name}");
        assert_eq!(fs.checkpoint_info().snapshot, state.snapshot, "{name}");
        assert_eq!(fs.latest_checkpoint(), exp.checkpoints.last().unwrap().0);
        assert!(check_tree(&mut fs, &mut dev, state) > 2, "{name}");
        check_statfs(&mut fs, &mut dev, state);
    }
    exp
}

fn lines(prefix: &str, from: u32, to: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for i in from..=to {
        out.extend_from_slice(format!("{prefix} {i:08}\n").as_bytes());
    }
    out
}

fn overlay(dst: &mut Vec<u8>, at: usize, src: &[u8]) {
    if dst.len() < at + src.len() {
        dst.resize(at + src.len(), 0);
    }
    dst[at..at + src.len()].copy_from_slice(src);
}

/// Read `len` bytes at `pos` through a fresh seek.
fn read_at(fs: &mut Nilfs2, dev: &mut MemoryBackend, path: &str, pos: u64, len: usize) -> Vec<u8> {
    let mut reader = fs.open_file_reader(dev, path).unwrap();
    reader.seek(SeekFrom::Start(pos)).unwrap();
    let mut out = vec![0xaa; len];
    let mut got = 0;
    while got < len {
        match reader.read(&mut out[got..]).unwrap() {
            0 => break,
            n => got += n,
        }
    }
    out.truncate(got);
    out
}

#[test]
fn reader_is_send() {
    fn send<T: Send>() {}
    send::<Nilfs2>();
}

#[test]
fn main_every_state_matches_the_kernel() {
    let exp = check_fixture("main");
    // Two snapshots with a plain checkpoint between them, then the latest.
    let snapshots: Vec<u64> = exp
        .states
        .iter()
        .filter(|s| s.snapshot)
        .map(|s| s.cno)
        .collect();
    assert_eq!(snapshots, [2, 4]);
    assert!(exp.checkpoints.iter().any(|c| c.0 == 3 && !c.1));
    let [a, b, latest] = &exp.states[..] else {
        panic!("three states expected");
    };
    // The states really differ.
    assert!(a.files.contains_key("only_in_a.txt") && !b.files.contains_key("only_in_a.txt"));
    assert!(b.files.contains_key("only_in_b.txt") && !latest.files.contains_key("only_in_b.txt"));
    assert!(a.files.contains_key("many/f000") && !b.files.contains_key("many/f000"));
    assert!(b.files.contains_key("many/f199") && !latest.files.contains_key("many"));
    assert!(latest.files.contains_key("latest/dir/file") && !b.files.contains_key("latest"));
    assert_eq!(a.files["hard1"].nlink, 3);
    assert_eq!(a.files["hard1"].inode, a.files["dir/hard3"].inode);
    assert_eq!(b.files["renamed"].nlink, 2);
    assert_eq!(a.files["owned"].mode, 0o104750);
    assert_eq!((a.files["owned"].uid, a.files["owned"].gid), (1000, 2000));
    assert_eq!(a.files.keys().filter(|k| k.len() == 255).count(), 1);
    assert_eq!(a.files["longlink"].size, 200);
}

#[test]
fn main_file_content_per_state() {
    let img = image("main");
    let first = lines("line", 1, 25000);
    let mut second = first.clone();
    overlay(&mut second, 100 * 1024, &lines("REWRITTEN", 1, 500));
    second.extend_from_slice(&lines("appended", 1, 2000));
    let third = lines("third", 1, 3000);
    // 342 blocks of 1 KiB: more than a two-level tree (3 * 63) can map.
    assert!(first.len() > 189 * 1024);

    for (checkpoint, want) in [(Some(2), &first), (Some(4), &second), (None, &third)] {
        let (mut fs, mut dev) = open_at(img.clone(), checkpoint);
        assert_eq!(&read_all(&mut fs, &mut dev, "big.txt"), want);
        assert_eq!(&read_all(&mut fs, &mut dev, "/./big.txt"), want);
        // Unaligned reads at seeked positions, across block boundaries.
        for (pos, len) in [(0, 1), (1023, 2), (5000, 7000), (want.len() as u64 - 3, 10)] {
            let end = (pos as usize + len).min(want.len());
            let got = read_at(&mut fs, &mut dev, "big.txt", pos, len);
            assert_eq!(got, want[pos as usize..end], "{checkpoint:?} at {pos}");
        }
        assert!(read_at(&mut fs, &mut dev, "big.txt", want.len() as u64 + 5, 4).is_empty());
        let mut reader = fs.open_file_reader(&mut dev, "big.txt").unwrap();
        assert_eq!(
            reader.seek(SeekFrom::End(-14)).unwrap(),
            want.len() as u64 - 14
        );
        assert!(reader.seek(SeekFrom::Current(-(1 << 40))).is_err());
    }

    let (mut fs, mut dev) = open_at(img.clone(), Some(2));
    assert_eq!(
        read_all(&mut fs, &mut dev, "dir/sub/deep/file"),
        b"deep file, first version\n"
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "only_in_a.txt"),
        b"only in the first snapshot\n"
    );
    assert_eq!(read_all(&mut fs, &mut dev, "many/f123"), b"f123\n");
    assert_eq!(fs.read_symlink(&mut dev, "link").unwrap(), "big.txt");
    assert_eq!(
        fs.read_symlink(&mut dev, "longlink").unwrap(),
        "dir/sub/".repeat(25)
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "dir/sub/../../hard1"),
        b"hard linked\n"
    );
    assert!(fs.open_file_reader(&mut dev, "only_in_b.txt").is_err());

    let (mut fs, mut dev) = open_at(img.clone(), Some(4));
    assert_eq!(
        read_all(&mut fs, &mut dev, "dir/sub/deep/file"),
        b"deep file, second version, longer than the first\n"
    );
    assert_eq!(fs.read_symlink(&mut dev, "link").unwrap(), "dir/sub");
    assert!(fs.open_file_reader(&mut dev, "only_in_a.txt").is_err());
    assert!(fs.open_file_reader(&mut dev, "hard1").is_err());

    let (mut fs, mut dev) = open_at(img, None);
    assert_eq!(
        read_all(&mut fs, &mut dev, "latest/dir/file"),
        b"only in the latest state\n"
    );
    assert!(fs.list_path(&mut dev, "many").is_err());
    assert_eq!(fs.volume_name(), "fstool-main");
    assert_eq!(fs.block_size(), 1024);
    assert_eq!(fs.inode_size(), 128);
    assert_ne!(fs.uuid(), [0; 16]);
}

#[test]
fn main_sparse_files() {
    let img = image("main");
    let mut first = b"head of the sparse file\n".to_vec();
    overlay(&mut first, 5000, &lines("sparse-a", 1, 100));
    overlay(&mut first, 70000 * 1024, &lines("sparse-b", 1, 300));
    overlay(&mut first, 67108860, b"tail");
    let mut second = first.clone();
    overlay(&mut second, 30000 * 1024, &lines("sparse-c", 1, 50));
    let mut third = second.clone();
    third.truncate(1 << 20);

    for (checkpoint, want) in [(Some(2), &first), (Some(4), &second), (None, &third)] {
        let (mut fs, mut dev) = open_at(img.clone(), checkpoint);
        let a = fs.getattr(&mut dev, Path::new("sparse.bin")).unwrap();
        assert_eq!(a.size, want.len() as u64);
        // Far fewer blocks than the size: the holes are not stored.
        assert!(a.blocks * 512 < 64 << 10, "{checkpoint:?}");
        assert_eq!(crc_of(&mut fs, &mut dev, "sparse.bin").0, crc32(want));
        for pos in [
            0u64,
            4990,
            6000,
            30000 * 1024 - 5,
            70000 * 1024 - 100,
            67108850,
        ] {
            let end = (pos as usize + 3000).min(want.len());
            if (pos as usize) < want.len() {
                let got = read_at(&mut fs, &mut dev, "sparse.bin", pos, 3000);
                assert_eq!(got, want[pos as usize..end], "{checkpoint:?} at {pos}");
            }
        }
    }

    // One block of data behind a terabyte of hole.
    let (mut fs, mut dev) = open_at(img.clone(), Some(4));
    let size = (1u64 << 40) + 9;
    assert_eq!(
        fs.getattr(&mut dev, Path::new("far.bin")).unwrap().size,
        size
    );
    assert_eq!(
        read_at(&mut fs, &mut dev, "far.bin", 1 << 40, 100),
        b"far away\n"
    );
    assert_eq!(
        read_at(&mut fs, &mut dev, "far.bin", (1 << 40) - 4, 8),
        b"\0\0\0\0far "
    );
    assert_eq!(
        read_at(&mut fs, &mut dev, "far.bin", 123 << 30, 5000),
        vec![0; 5000]
    );
    let (mut fs, mut dev) = open_at(img, None);
    assert!(fs.open_file_reader(&mut dev, "far.bin").is_err());
}

#[test]
fn checkpoint_selection() {
    let img = image("main");
    let (mut fs, mut dev) = open_at(img.clone(), None);
    let all = fs.checkpoints(&mut dev).unwrap();
    assert_eq!(fs.latest_checkpoint(), all.last().unwrap().number);
    assert_eq!(fs.checkpoint_info(), *all.last().unwrap());
    assert!(all.iter().all(|cp| cp.created > 1_700_000_000));
    // The same list is seen from an older checkpoint.
    let (mut old, mut old_dev) = open_at(img.clone(), Some(2));
    assert_eq!(old.checkpoints(&mut old_dev).unwrap(), all);
    assert_eq!(old.checkpoint_info(), all[1]);
    // A plain checkpoint opens too while the cleaner has not reclaimed it.
    let (mut plain, mut plain_dev) = open_at(img.clone(), Some(3));
    assert_eq!(
        read_all(&mut plain, &mut plain_dev, "transient"),
        b"between snapshots\n"
    );

    for missing in [0, all.last().unwrap().number + 1, u64::MAX] {
        let mut dev = MemoryBackend::from_bytes(img.clone());
        let options = Options {
            checkpoint: Some(missing),
        };
        match Nilfs2::open_with(&mut dev, options) {
            Err(fstool::Error::InvalidArgument(_)) => {}
            other => panic!("checkpoint {missing}: {:?}", other.map(|_| ())),
        }
    }
}

#[test]
fn dsync_log_is_rolled_forward() {
    // The expectation is the kernel's view of a copy it recovered (and
    // then closed with one more checkpoint).
    let exp = expectation("dsync");
    let (mut fs, mut dev) = open_at(image("dsync"), None);
    assert_eq!(check_tree(&mut fs, &mut dev, &exp.states[0]), 3);
    assert_eq!(fs.latest_checkpoint() + 1, exp.states[0].cno);
    // 150 lines of 25 bytes rewrite blocks 2..=5.
    assert_eq!(fs.recovered_blocks(), 4);
    let mut want = lines("before fdatasync", 1, 400);
    overlay(&mut want, 2048, &lines("AFTER FDATASYNC", 1, 150));
    assert_eq!(read_all(&mut fs, &mut dev, "file"), want);
    assert_eq!(read_all(&mut fs, &mut dev, "other"), b"untouched\n");
    // The same data-only log is not an fsync log to an older checkpoint.
    let (old, _) = open_at(image("dsync"), Some(1));
    assert_eq!(old.recovered_blocks(), 0);
}

/// The tree the script builds for the block-size fixtures: `tree_lines`
/// lines in `tree.txt`, a hole file with its second byte in block
/// `far_block`, `entries` files in `d` at the snapshot. The 4 KiB-page
/// images also hold a non-UTF-8 name.
fn check_block_size(name: &str, bs: u32, tree_lines: u32, far_block: usize, entries: usize) {
    let big_pages = bs > 4096;
    let exp = check_fixture(name);
    assert_eq!(exp.states.len(), 2);
    let img = image(name);
    let (mut fs, mut dev) = open_at(img.clone(), Some(exp.states[0].cno));
    assert_eq!(fs.block_size(), bs);
    assert_eq!(fs.volume_name(), format!("fstool-{bs}"));
    let want = lines(&format!("block size {bs}"), 1, tree_lines);
    // Past the six direct pointers, so mapped by a B-tree.
    assert!(want.len() > 6 * bs as usize);
    assert_eq!(read_all(&mut fs, &mut dev, "tree.txt"), want);
    let holes = read_all(&mut fs, &mut dev, "holes.bin");
    assert_eq!(holes.len(), far_block * bs as usize + 1);
    for (i, &b) in holes.iter().enumerate() {
        let want = match i / bs as usize {
            5 if i % bs as usize == 0 => b'x',
            n if n == far_block && i % bs as usize == 0 => b'y',
            _ => 0,
        };
        assert_eq!(b, want, "holes.bin at {i}");
    }
    assert_eq!(fs.read_symlink(&mut dev, "d/e/up").unwrap(), "../tree.txt");
    let listed = fs.list_path(&mut dev, "d").unwrap();
    assert_eq!(listed.len(), entries + 2);
    // The directory spans several blocks, except where the entries of the
    // fixture fit in one: at 4 KiB (100 entries, 4096 bytes) and at 64 KiB
    // (1200 entries; the kernel that wrote the image keeps no more than
    // the first block of a directory at that size, see the script).
    let dir = fs.getattr(&mut dev, Path::new("d")).unwrap();
    let dir_blocks = dir.size / u64::from(bs);
    let single = bs == 4096 || bs == 65536;
    assert_eq!(dir_blocks >= 2, !single, "{name}: {} bytes", dir.size);
    let last = format!("d/a-directory-entry-number-{}", entries - 1);
    // The small-page images give every entry a line of content; the
    // others, whose blocks are large, leave them empty.
    let content = if big_pages {
        String::new()
    } else {
        format!("{}\n", entries - 1)
    };
    assert_eq!(read_all(&mut fs, &mut dev, &last), content.as_bytes());
    // The non-UTF-8 name is listed lossily.
    let root = fs.list_path(&mut dev, "").unwrap();
    let raw: Vec<_> = root.iter().filter(|e| e.name.starts_with("raw-")).collect();
    assert_eq!(raw.len(), usize::from(!big_pages));
    if let Some(raw) = raw.first() {
        assert_eq!(raw.name, "raw-\u{fffd}\u{fffd}");
        assert_eq!((raw.kind, raw.size), (EntryKind::Regular, 4));
    }

    let (mut fs, mut dev) = open_at(img, None);
    let want = lines(&format!("second {bs}"), 1, 300);
    assert_eq!(read_all(&mut fs, &mut dev, "tree.txt"), want);
    if big_pages {
        // Entries 1000.. (at most 2000 of them) were removed after the
        // snapshot, which empties whole directory blocks where the
        // directory has several.
        let removed = entries.saturating_sub(1000).min(2000);
        assert_eq!(
            fs.list_path(&mut dev, "d").unwrap().len(),
            entries - removed + 2
        );
        assert!(
            fs.open_file_reader(&mut dev, "d/a-directory-entry-number-1100")
                .is_err()
        );
        let path = "d/a-directory-entry-number-999";
        assert_eq!(read_all(&mut fs, &mut dev, path), b"");
    }
}

#[test]
fn block_size_2048() {
    check_block_size("b2048", 2048, 12000, 700, 100);
}

#[test]
fn block_size_4096() {
    check_block_size("b4096", 4096, 12000, 700, 100);
}

// Block sizes above 4 KiB come from a 64 KiB-page kernel; see the header.

#[test]
fn block_size_8192() {
    check_block_size("b8192", 8192, 22000, 40, 3000);
}

#[test]
fn block_size_16384() {
    check_block_size("b16384", 16384, 22000, 40, 3000);
}

#[test]
fn block_size_32768() {
    check_block_size("b32768", 32768, 22000, 40, 3000);
}

#[test]
fn block_size_65536() {
    check_block_size("b65536", 65536, 22000, 40, 1200);
}
#[test]
fn inode_size_256() {
    let exp = check_fixture("inode256");
    assert_eq!(exp.states.len(), 2);
    let img = image("inode256");
    let (mut fs, mut dev) = open_at(img.clone(), None);
    assert_eq!(fs.inode_size(), 256);
    assert_eq!(
        read_all(&mut fs, &mut dev, "tree.txt"),
        lines("wide inodes", 1, 2000)
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "later"),
        b"after the snapshot\n"
    );
    assert!(fs.open_file_reader(&mut dev, "a/file-7").is_err());
    let (mut fs, mut dev) = open_at(img, Some(exp.states[0].cno));
    assert_eq!(read_all(&mut fs, &mut dev, "a/file-7"), b"7\n");
    assert!(fs.open_file_reader(&mut dev, "later").is_err());
}

const SB: usize = 1024;
const SB_LEN: usize = 1024;

fn sb2_offset(len: usize) -> usize {
    ((len >> 12) - 1) << 12
}

/// Recompute `s_sum` of the superblock at `off`, as mkfs does.
fn fix_sb_sum(img: &mut [u8], off: usize) {
    let bytes = usize::from(u16::from_le_bytes([img[off + 8], img[off + 9]])).clamp(20, SB_LEN);
    let seed = u32::from_le_bytes(img[off + 12..off + 16].try_into().unwrap());
    img[off + 16..off + 20].fill(0);
    let sum = !crc32_append(!seed, &img[off..off + bytes]);
    img[off + 16..off + 20].copy_from_slice(&sum.to_le_bytes());
}

fn le64_at(img: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(img[off..off + 8].try_into().unwrap())
}

#[test]
fn superblock_copies() {
    let img = image("b2048");
    let sb2 = sb2_offset(img.len());
    // The helper reproduces the stored checksum, so the mutations below
    // test what they mean to.
    let mut same = img.clone();
    fix_sb_sum(&mut same, SB);
    fix_sb_sum(&mut same, sb2);
    assert_eq!(same, img);
    let (mut fs, mut dev) = open_at(img.clone(), None);
    let want = read_all(&mut fs, &mut dev, "tree.txt");

    // Either copy alone is enough.
    for dead in [SB, sb2] {
        let mut one = img.clone();
        one[dead..dead + SB_LEN].fill(0);
        let (mut fs, mut dev) = open_at(one, None);
        assert_eq!(read_all(&mut fs, &mut dev, "tree.txt"), want);
        let mut one = img.clone();
        one[dead + 30] ^= 1; // checksum mismatch
        let (mut fs, mut dev) = open_at(one, None);
        assert_eq!(read_all(&mut fs, &mut dev, "tree.txt"), want);
    }
    // Neither: not NILFS2.
    let mut none = img.clone();
    none[SB..SB + SB_LEN].fill(0);
    none[sb2..sb2 + SB_LEN].fill(0);
    let mut dev = MemoryBackend::from_bytes(none);
    assert!(!nilfs2::probe(&mut dev).unwrap());
    assert!(Nilfs2::open(&mut dev).is_err());

    // A primary copy that points at a stale log loses to the secondary:
    // first by checkpoint number, then because its log chain is broken.
    let mut stale = img.clone();
    let cno = le64_at(&stale, SB + 56);
    stale[SB + 56..SB + 64].copy_from_slice(&(cno - 1).to_le_bytes());
    stale[SB + 64..SB + 72].copy_from_slice(&0u64.to_le_bytes());
    fix_sb_sum(&mut stale, SB);
    let (mut fs, mut dev) = open_at(stale.clone(), None);
    assert_eq!(fs.latest_checkpoint(), cno);
    assert_eq!(read_all(&mut fs, &mut dev, "tree.txt"), want);
    // ... and still when it claims to be the newer one.
    stale[SB + 56..SB + 64].copy_from_slice(&(cno + 5).to_le_bytes());
    fix_sb_sum(&mut stale, SB);
    let (mut fs, mut dev) = open_at(stale, None);
    assert_eq!(fs.latest_checkpoint(), cno);
    assert_eq!(read_all(&mut fs, &mut dev, "tree.txt"), want);

    // An image padded past the original device: the secondary copy is
    // found through the recorded device size.
    let mut padded = img.clone();
    padded[SB..SB + SB_LEN].fill(0);
    padded.extend_from_slice(&[0; 3 << 12]);
    assert!(!nilfs2::probe(&mut MemoryBackend::from_bytes(padded.clone())).unwrap());
    let mut padded = img.clone();
    padded.extend_from_slice(&[0; 3 << 12]);
    let (mut fs, mut dev) = open_at(padded, None);
    assert_eq!(read_all(&mut fs, &mut dev, "tree.txt"), want);
}

#[test]
fn probe_rejects_foreign_data() {
    for len in [0, 1, 1023, 1024, 2047, 2048, 4096, 1 << 16] {
        let mut dev = MemoryBackend::from_bytes(vec![0; len]);
        assert!(!nilfs2::probe(&mut dev).unwrap(), "{len} zero bytes");
        let mut dev = MemoryBackend::from_bytes(vec![0x34; len]);
        assert!(!nilfs2::probe(&mut dev).unwrap(), "{len} magic-like bytes");
        assert!(Nilfs2::open(&mut dev).is_err());
    }
}

/// Open every checkpoint of a damaged image and touch everything
/// reachable, with the work bounded: damage may produce huge sizes or
/// directory loops. Only panics and hangs are failures.
fn exercise(img: Vec<u8>) -> Vec<u8> {
    let mut dev = MemoryBackend::from_bytes(img);
    let _ = nilfs2::probe(&mut dev);
    let mut checkpoints = vec![None];
    if let Ok(mut fs) = Nilfs2::open(&mut dev) {
        if let Ok(list) = fs.checkpoints(&mut dev) {
            checkpoints.extend(list.iter().take(8).map(|cp| Some(cp.number)));
        }
        let _ = fs.snapshots(&mut dev);
    }
    for checkpoint in checkpoints {
        let Ok(mut fs) = Nilfs2::open_with(&mut dev, Options { checkpoint }) else {
            continue;
        };
        let _ = fs.statfs(&mut dev);
        let mut budget = 200;
        let mut dirs = vec![(String::new(), 0)];
        while let Some((dir, depth)) = dirs.pop() {
            let Ok(entries) = fs.list_path(&mut dev, &dir) else {
                continue;
            };
            for entry in entries {
                if budget == 0 {
                    break;
                }
                budget -= 1;
                let path = format!("{dir}/{}", entry.name);
                let _ = fs.getattr(&mut dev, Path::new(&path));
                let _ = fs.read_symlink(&mut dev, &path);
                if let Ok(mut reader) = fs.open_file_reader(&mut dev, &path) {
                    let mut buf = [0; 3000];
                    let _ = reader.read(&mut buf);
                    let _ = reader.seek(SeekFrom::End(-1500));
                    let _ = reader.read(&mut buf);
                }
                if entry.kind == EntryKind::Dir && depth < 6 {
                    dirs.push((path, depth + 1));
                }
            }
        }
    }
    dev.into_bytes()
}

#[test]
fn truncated_images_do_not_panic() {
    for name in ["dsync", "b4096"] {
        let img = image(name);
        let mut cuts: Vec<usize> = (0..img.len()).step_by(img.len() / 97).collect();
        cuts.extend([
            1023,
            1024,
            1025,
            2047,
            2048,
            4095,
            4097,
            img.len() - 4096,
            img.len() - 1,
        ]);
        for cut in cuts {
            exercise(img[..cut].to_vec());
        }
    }
}

#[test]
fn damaged_superblocks_do_not_panic() {
    let mut img = image("dsync");
    let sb2 = sb2_offset(img.len());
    // Every byte of the checksummed superblock, with the checksum repaired
    // so the damage is parsed, and the other copy gone so it is used.
    img[sb2..sb2 + SB_LEN].fill(0);
    for pos in 0..280 {
        if (16..20).contains(&pos) {
            continue;
        }
        for value in [0x00, 0x01, 0x7f, 0xff] {
            let old = img[SB + pos];
            let sum: [u8; 4] = img[SB + 16..SB + 20].try_into().unwrap();
            img[SB + pos] = value;
            fix_sb_sum(&mut img, SB);
            img = exercise(img);
            img[SB + pos] = old;
            img[SB + 16..SB + 20].copy_from_slice(&sum);
        }
    }
}

#[test]
fn damaged_metadata_does_not_panic() {
    // Steps sized so the whole test takes seconds in a debug build: one
    // pass over a damaged image costs up to a tenth of a second (every
    // open checksums a log; every path lookup scans directories).
    for (name, step) in [
        ("dsync", 41),
        ("b2048", 1999),
        ("b65536", 23497),
        ("main", 4999),
    ] {
        let mut img = image(name);
        // Every block that holds anything: summaries, super roots, B-tree
        // nodes, DAT, cpfile, ifile, directories and data alike.
        let used: Vec<usize> = (2048..img.len()).filter(|&i| img[i] != 0).collect();
        for (n, &pos) in used.iter().step_by(step).enumerate() {
            let old = img[pos];
            img[pos] = match n % 4 {
                0 => old ^ 0x01,
                1 => old ^ 0x80,
                2 => 0xff,
                _ => 0x00,
            };
            img = exercise(img);
            img[pos] = old;
        }
    }
}

#[test]
fn damaged_last_log_is_noticed() {
    // The log the superblocks point at is checksummed: damage to it must
    // be noticed, never read as valid metadata. What is left is either
    // nothing or the older state the other superblock copy still names.
    let img = image("b2048");
    let latest = open_at(img.clone(), None).0.latest_checkpoint();
    let pseg = le64_at(&img, SB + 64) as usize * 2048;
    for delta in [0, 5, 9, 41, 2048, 2048 + 100] {
        let mut bad = img.clone();
        bad[pseg + delta] ^= 0x10;
        let mut dev = MemoryBackend::from_bytes(bad);
        if let Ok(fs) = Nilfs2::open(&mut dev) {
            assert!(
                fs.latest_checkpoint() < latest,
                "byte {delta} of the last log"
            );
        }
    }
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = fstool::block::MemoryBackend::from_bytes(image("b2048"));
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Nilfs2);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "nilfs2");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
