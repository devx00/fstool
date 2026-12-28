//! Minix filesystem reader tests.
//!
//! Fixtures come from `tests/minix_mkfixtures.sh` (with its helper
//! `tests/minix_mkimage.py`), run as root in
//! `docker run --rm --privileged ubuntu:24.04` on an aarch64 Linux
//! 6.8.0-100-generic VM, with util-linux 2.39.3 (`mkfs.minix`,
//! `fsck.minix`), Python 3.12.3 and the kernel's own `minix.ko` taken from
//! `linux-modules-extra-6.8.0-100-generic` (inserted for the run, removed
//! afterwards).
//!
//! Written by `mkfs.minix -1|-2|-3 -n 14|30 -i 128` on an 80 KiB file and
//! populated through a loop mount of the Linux driver, then checked with
//! `fsck.minix -f`:
//!
//! * `minix_v1n14.img`, `minix_v1n30.img`, `minix_v2n14.img`,
//!   `minix_v2n30.img`, `minix_v3.img`
//!
//! Populated by the Linux driver on an empty volume laid out by the
//! helper's hand-written image writer, because `mkfs.minix` only makes
//! 1024-byte blocks:
//!
//! * `minix_v3_4k.img` — V3, 4096-byte blocks
//!
//! HAND-MADE by that writer from the same tree, because neither
//! `mkfs.minix` nor the Linux driver handles a byte-swapped volume or a
//! non-zero `s_log_zone_size`. The writer is validated in the generator
//! script by mounting its little-endian, zone == block output of every
//! version with the kernel driver (`diff -r` plus a `stat` comparison
//! against the source tree) and by `fsck.minix`:
//!
//! * `minix_be_v1.img` — V1, 30-character names, big-endian
//! * `minix_be_v2z.img` — V2, 14-character names, big-endian, 2 KiB zones
//! * `minix_be_v3.img` — V3, big-endian
//! * `minix_zone_v1.img` — V1, 14-character names, 2 KiB zones
//! * `minix_zone_v3.img` — V3, 2048-byte blocks, 4 KiB zones
//!
//! Every image holds the same tree (`populate` in the helper); file
//! payloads are `pat(offset)` below, so the tests regenerate the source
//! data instead of storing it.

#![cfg(feature = "minix")]

use fstool::block::{BlockDevice, MemoryBackend};
use fstool::fs::EntryKind;
use fstool::fs::minix::{self, Minix, Version};
use std::io::{Read, Seek, SeekFrom};

struct Fixture {
    name: &'static str,
    bytes: &'static [u8],
    version: Version,
    name_len: u32,
    block: u32,
    log_zone: u32,
    big: bool,
    /// `stat -f` of the Linux mount (free blocks), where the kernel
    /// populated the image.
    kernel_free: Option<u64>,
}

macro_rules! fixture {
    ($file:literal, $v:ident, $n:literal, $bs:literal, $lz:literal, $big:literal, $free:expr) => {
        Fixture {
            name: $file,
            bytes: include_bytes!($file),
            version: Version::$v,
            name_len: $n,
            block: $bs,
            log_zone: $lz,
            big: $big,
            kernel_free: $free,
        }
    };
}

const FIXTURES: &[Fixture] = &[
    fixture!("minix_v1n14.img", V1, 14, 1024, 0, false, Some(32)),
    fixture!("minix_v1n30.img", V1, 30, 1024, 0, false, Some(31)),
    fixture!("minix_v2n14.img", V2, 14, 1024, 0, false, Some(21)),
    fixture!("minix_v2n30.img", V2, 30, 1024, 0, false, Some(20)),
    fixture!("minix_v3.img", V3, 60, 1024, 0, false, Some(18)),
    fixture!("minix_v3_4k.img", V3, 60, 4096, 0, false, Some(2)),
    fixture!("minix_be_v1.img", V1, 30, 1024, 0, true, None),
    fixture!("minix_be_v2z.img", V2, 14, 1024, 1, true, None),
    fixture!("minix_be_v3.img", V3, 60, 1024, 0, true, None),
    fixture!("minix_zone_v1.img", V1, 14, 1024, 1, false, None),
    fixture!("minix_zone_v3.img", V3, 60, 2048, 1, false, None),
];

impl Fixture {
    fn unit(&self) -> u64 {
        u64::from(self.block) << self.log_zone
    }

    fn pointers(&self) -> u64 {
        u64::from(self.block) / if self.version == Version::V1 { 2 } else { 4 }
    }

    /// Data runs of `sparse.bin` and its total size, as `populate` wrote
    /// them: one at the start, one straddling the single/double indirect
    /// boundary and, where the version and the 2 GiB size limit allow,
    /// one straddling the double/triple boundary; then a trailing hole.
    fn sparse(&self) -> (Vec<(u64, u64)>, u64) {
        let (unit, p) = (self.unit(), self.pointers());
        let mut runs = vec![(0, unit + 10)];
        for (n, edge) in [7 + p, 7 + p + p * p].into_iter().enumerate() {
            let start = edge * unit - 5;
            if (n == 1 && self.version == Version::V1) || start + unit + 10 >= 1 << 31 {
                continue;
            }
            runs.push((start, unit + 10));
        }
        let (start, len) = runs[runs.len() - 1];
        (runs, start + len + 3 * unit)
    }

    fn has_triple(&self) -> bool {
        self.sparse().0.len() == 3
    }

    fn open(&self) -> (Minix, MemoryBackend) {
        let mut dev = MemoryBackend::from_bytes(self.bytes.to_vec());
        assert!(minix::probe(&mut dev).unwrap(), "{}", self.name);
        (Minix::open(&mut dev).unwrap(), dev)
    }

    fn max_name(&self) -> String {
        let mut s = format!("max-name-{}", "0123456789".repeat(6));
        s.truncate(self.name_len as usize);
        s
    }

    fn gid(&self) -> u32 {
        if self.version == Version::V1 {
            100
        } else {
            1001
        }
    }
}

fn pat(o: u64) -> u8 {
    (o * 7 + (o >> 8) * 13 + (o >> 16)) as u8
}

fn names(fs: &Minix, dev: &mut MemoryBackend, path: &str) -> Vec<String> {
    let mut names: Vec<_> = fs
        .list_path(dev, path)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    names
}

fn contents(fs: &Minix, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

#[test]
fn geometry_and_statfs() {
    for f in FIXTURES {
        let (mut fs, mut dev) = f.open();
        assert_eq!(fs.version(), f.version, "{}", f.name);
        assert_eq!(fs.is_big_endian(), f.big, "{}", f.name);
        assert_eq!(fs.name_max(), f.name_len, "{}", f.name);
        assert_eq!(fs.block_size(), f.block, "{}", f.name);
        assert_eq!(fs.zone_size(), f.unit(), "{}", f.name);
        assert_eq!(fs.inode_count(), 128, "{}", f.name);
        // V1/V2 record a clean unmount; V3 has no state word.
        let state = (f.version != Version::V3).then_some(1);
        assert_eq!(fs.state(), state, "{}", f.name);
        if f.kernel_free.is_some() {
            assert_eq!(
                u64::from(fs.zone_count()) * f.unit(),
                f.bytes.len() as u64,
                "{}",
                f.name
            );
        }

        let st = fstool::fs::Filesystem::statfs(&mut fs, &mut dev).unwrap();
        assert_eq!(st.block_size, f.block, "{}", f.name);
        assert_eq!(st.name_max, f.name_len, "{}", f.name);
        assert_eq!(st.inodes, 128, "{}", f.name);
        // 95 inodes in use, as `stat -f` on the Linux mount reports.
        assert_eq!(st.inodes_free, 33, "{}", f.name);
        // The hand-written writer leaves exactly two zones free.
        let free = f.kernel_free.unwrap_or(2 << f.log_zone);
        assert_eq!(st.blocks_free, free, "{}", f.name);
        assert_eq!(st.blocks_avail, free, "{}", f.name);
        assert!(st.blocks > free && st.blocks < u64::from(fs.zone_count()) << f.log_zone);
    }
    // Linux `stat -f` block totals: zones behind the inode table.
    let total = |i: usize| {
        let (mut fs, mut dev) = FIXTURES[i].open();
        fstool::fs::Filesystem::statfs(&mut fs, &mut dev)
            .unwrap()
            .blocks
    };
    assert_eq!([total(0), total(2), total(4), total(5)], [72, 68, 68, 42]);
}

#[test]
fn listings() {
    for f in FIXTURES {
        let (fs, mut dev) = f.open();
        let mut root: Vec<String> = [
            "a",
            "big.bin",
            "bin",
            "caf\u{fffd}",
            "dev",
            "empty",
            "emptydir",
            "etc",
            "hello.txt",
            "many",
            "sparse.bin",
        ]
        .map(String::from)
        .to_vec();
        root.push(f.max_name());
        root.sort();
        assert_eq!(names(&fs, &mut dev, "/"), root, "{}", f.name);
        assert_eq!(names(&fs, &mut dev, ""), root);
        assert_eq!(names(&fs, &mut dev, "/a/../bin/.."), root);
        assert_eq!(
            names(&fs, &mut dev, "bin"),
            ["run-hard", "run.sh", "suid"],
            "{}",
            f.name
        );
        assert_eq!(
            names(&fs, &mut dev, "/dev/"),
            ["console", "fifo", "sdb1", "sock"]
        );
        assert_eq!(
            names(&fs, &mut dev, "etc"),
            ["link", "longlink", "run-other"]
        );
        assert_eq!(names(&fs, &mut dev, "emptydir"), [] as [&str; 0]);
        assert_eq!(names(&fs, &mut dev, "a/b/c/d"), ["deep.txt"]);
        // 70 entries span several directory blocks at every entry size.
        let many: Vec<String> = (0..70).map(|i| format!("f{i:02}")).collect();
        assert_eq!(names(&fs, &mut dev, "many"), many, "{}", f.name);

        let list = fs.list_path(&mut dev, "/").unwrap();
        let entry = |n: &str| list.iter().find(|e| e.name == n).unwrap();
        assert_eq!(entry("a").kind, EntryKind::Dir);
        assert_eq!(entry("hello.txt").kind, EntryKind::Regular);
        assert_eq!(entry("hello.txt").size, 12);
        assert_eq!(entry("big.bin").size, 9 * f.unit() + 100);
        let dev_list = fs.list_path(&mut dev, "dev").unwrap();
        let kind = |n: &str| dev_list.iter().find(|e| e.name == n).unwrap().kind;
        assert_eq!(kind("console"), EntryKind::Char);
        assert_eq!(kind("sdb1"), EntryKind::Block);
        assert_eq!(kind("fifo"), EntryKind::Fifo);
        assert_eq!(kind("sock"), EntryKind::Socket);
        let etc = fs.list_path(&mut dev, "etc").unwrap();
        let link = etc.iter().find(|e| e.name == "link").unwrap();
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(link.inode, fs.attrs(&mut dev, "etc/link").unwrap().inode);

        assert!(fs.list_path(&mut dev, "hello.txt").is_err());
        assert!(fs.list_path(&mut dev, "nope").is_err());
        assert!(fs.attrs(&mut dev, "hello.txt/x").is_err());
    }
}

#[test]
fn attributes() {
    for f in FIXTURES {
        let (fs, mut dev) = f.open();
        let v1 = f.version == Version::V1;
        let a = fs.attrs(&mut dev, "hello.txt").unwrap();
        assert_eq!(a.kind, EntryKind::Regular, "{}", f.name);
        assert_eq!((a.mode, a.uid, a.gid), (0o644, 1000, f.gid()), "{}", f.name);
        assert_eq!((a.size, a.nlink), (12, 1), "{}", f.name);
        assert_eq!(a.mtime, 1_700_000_000, "{}", f.name);
        if v1 {
            // One timestamp per inode.
            assert_eq!((a.atime, a.ctime), (a.mtime, a.mtime), "{}", f.name);
        } else {
            assert_eq!(a.atime, 1_600_000_000, "{}", f.name);
            // Set by the generator run, long after the fixed mtime.
            assert!(a.ctime > 1_750_000_000, "{}", f.name);
        }
        assert_eq!(a.blocks, u64::from(f.block / 512), "{}", f.name);

        let e = fs.attrs(&mut dev, "empty").unwrap();
        assert_eq!((e.mode, e.uid, e.gid, e.size), (0o600, 0, 0, 0));
        assert_eq!(fs.attrs(&mut dev, "bin/suid").unwrap().mode, 0o4755);

        // Three names, one inode.
        let run = fs.attrs(&mut dev, "bin/run.sh").unwrap();
        assert_eq!((run.mode, run.nlink), (0o755, 3), "{}", f.name);
        for other in ["bin/run-hard", "etc/run-other"] {
            let o = fs.attrs(&mut dev, other).unwrap();
            assert_eq!(o.inode, run.inode, "{}", f.name);
            assert_eq!(contents(&fs, &mut dev, other), b"#!/bin/sh\necho hi\n");
        }

        let root = fs.attrs(&mut dev, "/").unwrap();
        assert_eq!((root.kind, root.inode), (EntryKind::Dir, 1));
        assert_eq!(root.nlink, 8, "{}", f.name); // ".", ".." and six subdirectories
        let bin = fs.attrs(&mut dev, "bin").unwrap();
        assert_eq!((bin.kind, bin.nlink), (EntryKind::Dir, 2));
        assert_eq!(bin.mtime, 1_450_000_000, "{}", f.name);
        if !v1 {
            assert_eq!(bin.atime, 1_400_000_000, "{}", f.name);
        }
        assert_eq!(fs.attrs(&mut dev, "a").unwrap().nlink, 3);

        let c = fs.attrs(&mut dev, "dev/console").unwrap();
        // mknod(2) under the generator's umask of 022.
        assert_eq!((c.kind, c.mode), (EntryKind::Char, 0o600), "{}", f.name);
        assert_eq!(c.rdev, (5 << 8) | 1, "{}", f.name);
        let b = fs.attrs(&mut dev, "dev/sdb1").unwrap();
        assert_eq!((b.kind, b.mode), (EntryKind::Block, 0o640), "{}", f.name);
        assert_eq!(b.rdev, (8 << 8) | 17, "{}", f.name);
        let fifo = fs.attrs(&mut dev, "dev/fifo").unwrap();
        assert_eq!(
            (fifo.kind, fifo.mode, fifo.rdev),
            (EntryKind::Fifo, 0o644, 0)
        );
        let sock = fs.attrs(&mut dev, "dev/sock").unwrap();
        assert_eq!((sock.kind, sock.rdev), (EntryKind::Socket, 0));
        assert!(fs.open_file_reader(&mut dev, "dev/console").is_err());
        assert!(fs.open_file_reader(&mut dev, "bin").is_err());
    }
}

#[test]
fn symlinks() {
    for f in FIXTURES {
        let (fs, mut dev) = f.open();
        assert_eq!(
            fs.read_symlink(&mut dev, "etc/link").unwrap(),
            "../hello.txt"
        );
        let long = format!("/{}", ["0123456789abcdef"; 12].join("/"));
        assert_eq!(long.len(), 204);
        assert_eq!(fs.read_symlink(&mut dev, "etc/longlink").unwrap(), long);
        let a = fs.attrs(&mut dev, "etc/link").unwrap();
        assert_eq!((a.kind, a.size, a.nlink), (EntryKind::Symlink, 12, 1));
        assert_eq!(a.mtime, 1_500_000_002, "{}", f.name);
        if f.version != Version::V1 {
            assert_eq!(a.atime, 1_500_000_001, "{}", f.name);
        }
        // Links are not followed, and only links can be read as links.
        assert!(fs.list_path(&mut dev, "etc/link").is_err());
        assert!(fs.read_symlink(&mut dev, "hello.txt").is_err());
    }
}

#[test]
fn small_files_and_names() {
    for f in FIXTURES {
        let (fs, mut dev) = f.open();
        assert_eq!(contents(&fs, &mut dev, "hello.txt"), b"hello minix\n");
        assert_eq!(contents(&fs, &mut dev, "/empty"), b"");
        assert_eq!(contents(&fs, &mut dev, "a/b/c/d/deep.txt"), b"deep\n");
        assert_eq!(
            contents(&fs, &mut dev, "a/b/../b/./c/d/deep.txt"),
            b"deep\n"
        );
        assert_eq!(contents(&fs, &mut dev, "many/f00"), b"0\n");
        assert_eq!(contents(&fs, &mut dev, "many/f35"), b"35\n");
        assert_eq!(contents(&fs, &mut dev, "many/f69"), b"");
        // A name that fills the whole entry has no terminator on disk.
        let max = f.max_name();
        assert_eq!(max.len(), f.name_len as usize);
        assert_eq!(contents(&fs, &mut dev, &max), b"max\n", "{}", f.name);
        assert!(fs.attrs(&mut dev, &max[..max.len() - 1]).is_err());
        // The name is the bytes "caf\xe9": listed and resolved lossily.
        assert_eq!(contents(&fs, &mut dev, "caf\u{fffd}"), b"latin1\n");
    }
}

#[test]
fn dense_file_crosses_into_single_indirect() {
    for f in FIXTURES {
        let (fs, mut dev) = f.open();
        let len = 9 * f.unit() + 100;
        let expect: Vec<u8> = (0..len).map(pat).collect();
        assert!(contents(&fs, &mut dev, "big.bin") == expect, "{}", f.name);
        let a = fs.attrs(&mut dev, "big.bin").unwrap();
        assert_eq!(a.size, len);

        // Seeks land on the right bytes on both sides of the boundary.
        let mut r = fs.open_file_reader(&mut dev, "big.bin").unwrap();
        let at = 7 * f.unit() - 3;
        assert_eq!(r.seek(SeekFrom::Start(at)).unwrap(), at);
        let mut buf = [0u8; 9];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf.to_vec(), (at..at + 9).map(pat).collect::<Vec<_>>());
        assert_eq!(r.seek(SeekFrom::End(-4)).unwrap(), len - 4);
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, (len - 4..len).map(pat).collect::<Vec<_>>());
        assert_eq!(r.seek(SeekFrom::Current(100)).unwrap(), len + 100);
        assert_eq!(r.read(&mut buf).unwrap(), 0);
        assert!(r.seek(SeekFrom::Current(-(len as i64) - 200)).is_err());
    }
}

/// `sparse.bin` has data on both sides of the single/double indirect
/// boundary and (V2/V3, where the 2 GiB limit allows) of the
/// double/triple boundary, with holes everywhere else.
#[test]
fn sparse_file_crosses_double_and_triple_indirect() {
    let mut triples = 0;
    for f in FIXTURES {
        let (fs, mut dev) = f.open();
        let (runs, size) = f.sparse();
        let unit = f.unit();
        let expected = |o: u64| {
            if runs.iter().any(|&(s, l)| (s..s + l).contains(&o)) {
                pat(o)
            } else {
                0
            }
        };
        assert_eq!(
            runs.len(),
            if f.version == Version::V1 { 2 } else { 3 } - usize::from(f.block == 4096)
        );
        triples += usize::from(f.has_triple());
        assert_eq!(
            fs.attrs(&mut dev, "sparse.bin").unwrap().size,
            size,
            "{}",
            f.name
        );
        let mut r = fs.open_file_reader(&mut dev, "sparse.bin").unwrap();
        // Each run with a zone of hole on either side, plus the far ends
        // and the middle of each hole.
        let mut windows: Vec<(u64, u64)> = runs
            .iter()
            .map(|&(s, l)| (s.saturating_sub(unit), l + 2 * unit))
            .collect();
        windows.push((size - unit - 7, unit + 7));
        for pair in runs.windows(2) {
            windows.push(((pair[0].0 + pair[1].0) / 2, 3 * unit));
        }
        for (start, len) in windows {
            let len = len.min(size - start);
            r.seek(SeekFrom::Start(start)).unwrap();
            let mut got = vec![0u8; len as usize];
            r.read_exact(&mut got).unwrap();
            let want: Vec<u8> = (start..start + len).map(expected).collect();
            assert!(got == want, "{} window at {start}", f.name);
            assert!(want.iter().any(|&b| b != 0) || start > runs[0].1);
        }
        r.seek(SeekFrom::End(0)).unwrap();
        assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 0);
        // Whole-file read where the file is small enough to keep fast.
        if size < 80 << 20 {
            let mut all = Vec::new();
            r.seek(SeekFrom::Start(0)).unwrap();
            r.read_to_end(&mut all).unwrap();
            assert_eq!(all.len() as u64, size);
            let ok = all
                .iter()
                .enumerate()
                .all(|(o, &b)| b == expected(o as u64));
            assert!(ok, "{}", f.name);
        }
    }
    // V2 and V3, kernel-written and hand-made, either byte order.
    assert_eq!(triples, 6);
}

#[test]
fn rejects_foreign_and_absurd_superblocks() {
    for len in [0usize, 1023, 1024, 1055, 1056, 4096] {
        let mut dev = MemoryBackend::from_bytes(vec![0u8; len]);
        assert!(!minix::probe(&mut dev).unwrap());
        assert!(Minix::open(&mut dev).is_err());
        let mut dev = MemoryBackend::from_bytes(vec![0xffu8; len]);
        assert!(!minix::probe(&mut dev).unwrap());
    }
    let base = FIXTURES[0].bytes;
    // A magic alone, over an otherwise empty superblock, is not Minix.
    let mut img = vec![0u8; base.len()];
    img[1040..1042].copy_from_slice(&base[1040..1042]);
    let mut dev = MemoryBackend::from_bytes(img);
    assert!(!minix::probe(&mut dev).unwrap());
    assert!(Minix::open(&mut dev).is_err());
    // Absurd zone shift, zero inodes, first data zone inside the inode table.
    for (off, val) in [(1034usize, 0x40u8), (1024, 0), (1032, 2)] {
        let mut img = base.to_vec();
        img[off] = val;
        img[off + 1] = 0;
        let mut dev = MemoryBackend::from_bytes(img);
        assert!(!minix::probe(&mut dev).unwrap(), "offset {off}");
        assert!(Minix::open(&mut dev).is_err());
    }
    // V3 block sizes the format cannot mean.
    for bs in [0u16, 512, 1000] {
        let mut img = FIXTURES[4].bytes.to_vec();
        img[1052..1054].copy_from_slice(&bs.to_le_bytes());
        let mut dev = MemoryBackend::from_bytes(img);
        assert!(!minix::probe(&mut dev).unwrap(), "block size {bs}");
    }
}

/// Walk everything reachable, reading the head and tail of every file.
/// Bounded in depth and node count: a corrupted directory may point at
/// its own ancestors.
fn walk(fs: &Minix, dev: &mut MemoryBackend, path: &str, depth: u32, budget: &mut u32) {
    let Ok(entries) = fs.list_path(dev, path) else {
        return;
    };
    for e in entries {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let child = format!("{path}/{}", e.name);
        let _ = fs.attrs(dev, &child);
        match e.kind {
            EntryKind::Dir if depth < 6 => walk(fs, dev, &child, depth + 1, budget),
            EntryKind::Symlink => {
                let _ = fs.read_symlink(dev, &child);
            }
            EntryKind::Regular => {
                if let Ok(mut r) = fs.open_file_reader(dev, &child) {
                    let mut buf = vec![0u8; 16384];
                    let _ = r.read(&mut buf);
                    let _ = r.seek(SeekFrom::End(-9000));
                    let _ = r.read(&mut buf);
                }
            }
            _ => {}
        }
    }
}

fn exercise(bytes: Vec<u8>) {
    let mut dev = MemoryBackend::from_bytes(bytes);
    let _ = minix::probe(&mut dev);
    if let Ok(mut fs) = Minix::open(&mut dev) {
        let _ = fstool::fs::Filesystem::statfs(&mut fs, &mut dev);
        let mut budget = 400;
        walk(&fs, &mut dev, "", 0, &mut budget);
    }
}

#[test]
fn truncated_images_never_panic() {
    for f in FIXTURES {
        let len = f.bytes.len();
        let mut cuts: Vec<usize> = (0..len).step_by(len / 97).collect();
        cuts.extend([
            1,
            1023,
            1024,
            1025,
            1040,
            1055,
            1056,
            2047,
            2048,
            4095,
            len - 1,
        ]);
        for cut in cuts {
            exercise(f.bytes[..cut].to_vec());
        }
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    for f in FIXTURES {
        // Superblock, bitmaps, inode table and the first directory and
        // indirect blocks sit at the front of every fixture.
        let meta = 24 * f.unit() as usize;
        let mut seed = 0x9e37_79b9_u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        // Every superblock byte, with three different damages.
        for off in 1024..1056 {
            for val in [0x00, 0xff, f.bytes[off] ^ 0x80] {
                let mut img = f.bytes.to_vec();
                img[off] = val;
                exercise(img);
            }
        }
        for _ in 0..300 {
            let mut img = f.bytes.to_vec();
            let off = 2 * f.block as usize + next() as usize % (meta - 2 * f.block as usize);
            img[off] ^= 1 << (next() % 8);
            exercise(img);
        }
        for _ in 0..150 {
            let mut img = f.bytes.to_vec();
            for _ in 0..8 {
                let off = next() as usize % img.len();
                img[off] = next() as u8;
            }
            exercise(img);
        }
    }
}

/// The opened handle and its reader work through `dyn BlockDevice`.
#[test]
fn works_through_a_trait_object() {
    let f = &FIXTURES[3];
    let mut mem = MemoryBackend::from_bytes(f.bytes.to_vec());
    let dev: &mut dyn BlockDevice = &mut mem;
    let fs = minix::open(dev).unwrap();
    let mut out = String::new();
    fs.open_file_reader(dev, "hello.txt")
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(out, "hello minix\n");
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&fs);
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = fstool::block::MemoryBackend::from_bytes(include_bytes!("minix_v3.img").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Minix);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "minix");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
