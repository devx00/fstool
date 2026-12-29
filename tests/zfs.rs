//! Read tests for the OpenZFS reader against pools made by real OpenZFS.
//!
//! Fixtures: `tests/zfs_*.zimg`, one per 64 MiB file vdev, built by
//! `tests/zfs_gen.sh` inside a privileged `ubuntu:24.04` container on a
//! Linux 6.8.0-100-generic VM with `/lib/modules` mounted read-only:
//! zfsutils-linux 2.2.2-0ubuntu9.5 (zfs-kmod 2.2.2-0ubuntu9.4), Python
//! 3.12.3 for the file contents.
//!
//! ```text
//! docker run -d --name zfsfx --privileged -v /lib/modules:/lib/modules:ro \
//!     -v /zfs2fx:/zfs2fx <ubuntu:24.04 + zfsutils-linux> sleep 86400
//! docker cp tests/zfs_gen.sh zfsfx:/gen.sh; docker cp tests/zfs_clean.py zfsfx:/clean.py
//! docker exec zfsfx bash /gen.sh          # creates, fills and exports every pool
//! docker cp zfsfx:/zfs2fx ./raw
//! ZFS_FIXTURE_SRC=./raw cargo test --no-default-features --features zfs,ramfs \
//!     --test zfs pack_fixtures -- --ignored
//! ```
//!
//! (The vdev directory must be bind-mounted at the same path in the VM and
//! the container: the kernel module opens file vdevs by path.)
//! `zfs_gen.sh` has the exact `zpool`/`zfs` commands. After each export,
//! `zfs_clean.py` zeroes every sector no block pointer references (it
//! takes the list from `zdb -bbbbb` and re-verifies the result with
//! `zdb -bcc`), which only removes freed copy-on-write garbage so the
//! images pack small. `pack_fixtures` below stores the non-zero extents
//! LZ4-compressed.
//!
//! Pools: `single` (ZPL features), `algos` (every compression and checksum
//! algorithm), `extra` (16 MiB blocks, gang blocks, ditto copies,
//! snapshots, a clone, a zvol), `mir0/1` (mirror),
//! `crypt` (native encryption), `old28` and `old1` (pool versions 28 and 1),
//! `rz1_*`, `rz2_*` (ashift 12), `rz3_*` (RAID-Z1/2/3), `multi0/1` plus
//! `multi_log` (two top-level vdevs and a log device), `draid0` (one
//! member of a dRAID pool) and `cached` (an L2ARC device).
//!
//! Big-endian pools `bepool` and `berz0..2` (RAID-Z1) come from FreeBSD
//! 14.5-RELEASE powerpc64 (hw.byteorder 4321, zfs-2.2.9-FreeBSD_g079ba86d7):
//! the `bootonly.iso` live shell booted under `qemu-system-ppc64 -M pseries`
//! (QEMU 11.1.3, TCG) with four 64 MiB raw files as virtio disks, driven
//! over the serial console by `tests/zfs_be_drive.py` running
//! `tests/zfs_be.cmds`; the images were then cleaned by `zfs_clean.py` like
//! the others (Linux `zdb` reads either byte order). Nothing is
//! hand-crafted.

#![cfg(feature = "zfs")]

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use fstool::block::BlockDevice;
use fstool::compression::{Algo, compress, decompress};
use fstool::fs::zfs::{self, DatasetKind, Key, Options, Zfs};
use fstool::fs::{EntryKind, Filesystem};

const CHUNK: usize = 4096;

/// Sparse in-memory device: only chunks that are not all zero are held, so
/// a 64 MiB vdev costs what its fixture does.
#[derive(Clone)]
struct Sparse {
    size: u64,
    chunks: HashMap<u64, Vec<u8>>,
    pos: u64,
}

impl Sparse {
    /// Decode a `tests/zfs_*.zimg` fixture: an 8-byte raw length, then an
    /// LZ4 block holding `ZFSSPRS1`, the device size and `(offset, length,
    /// bytes)` extents.
    fn from_fixture(packed: &[u8]) -> Sparse {
        let raw_len = u64::from_le_bytes(packed[..8].try_into().unwrap()) as usize;
        let raw = decompress(Algo::Lz4, &packed[8..], raw_len).unwrap();
        assert_eq!(&raw[..8], b"ZFSSPRS1");
        let size = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let mut dev = Sparse {
            size,
            chunks: HashMap::new(),
            pos: 0,
        };
        let mut at = 16;
        while at < raw.len() {
            let off = u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
            let len = u32::from_le_bytes(raw[at + 8..at + 12].try_into().unwrap()) as usize;
            dev.put(off, &raw[at + 12..at + 12 + len]);
            at += 12 + len;
        }
        dev
    }

    fn load(name: &str) -> Sparse {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(format!("zfs_{name}.zimg"));
        Sparse::from_fixture(&std::fs::read(&path).unwrap_or_else(|e| panic!("{path:?}: {e}")))
    }

    fn put(&mut self, mut off: u64, mut data: &[u8]) {
        while !data.is_empty() {
            let within = (off % CHUNK as u64) as usize;
            let n = (CHUNK - within).min(data.len());
            let chunk = self
                .chunks
                .entry(off / CHUNK as u64)
                .or_insert_with(|| vec![0; CHUNK]);
            chunk[within..within + n].copy_from_slice(&data[..n]);
            off += n as u64;
            data = &data[n..];
        }
    }

    /// A copy cut down to `size` bytes.
    fn truncated(&self, size: u64) -> Sparse {
        let mut dev = self.clone();
        dev.size = size;
        dev.chunks.retain(|&i, _| i * (CHUNK as u64) < size);
        dev
    }

    /// Offsets of every non-zero chunk, ascending.
    fn used(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self.chunks.keys().map(|i| i * CHUNK as u64).collect();
        v.sort_unstable();
        v
    }
}

impl Read for Sparse {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (self.size.saturating_sub(self.pos)).min(buf.len() as u64) as usize;
        let mut done = 0;
        while done < n {
            let off = self.pos + done as u64;
            let within = (off % CHUNK as u64) as usize;
            let take = (CHUNK - within).min(n - done);
            match self.chunks.get(&(off / CHUNK as u64)) {
                Some(c) => buf[done..done + take].copy_from_slice(&c[within..within + take]),
                None => buf[done..done + take].fill(0),
            }
            done += take;
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for Sparse {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = (self.size.saturating_sub(self.pos)).min(buf.len() as u64) as usize;
        let pos = self.pos;
        self.put(pos, &buf[..n]);
        self.pos += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for Sparse {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => x as i128,
            SeekFrom::Current(x) => self.pos as i128 + x as i128,
            SeekFrom::End(x) => self.size as i128 + x as i128,
        };
        self.pos = u64::try_from(new).map_err(|_| io::Error::other("bad seek"))?;
        Ok(self.pos)
    }
}

impl BlockDevice for Sparse {
    fn block_size(&self) -> u32 {
        512
    }
    fn total_size(&self) -> u64 {
        self.size
    }
    fn sync(&mut self) -> fstool::Result<()> {
        Ok(())
    }
}

/// Regenerate the committed fixtures from raw vdev images:
/// `ZFS_FIXTURE_SRC=<dir of *.img> cargo test --test zfs pack_fixtures -- --ignored`
#[test]
#[ignore]
fn pack_fixtures() {
    let src = PathBuf::from(std::env::var("ZFS_FIXTURE_SRC").expect("ZFS_FIXTURE_SRC"));
    let out_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("img") {
            continue;
        }
        let image = std::fs::read(&path).unwrap();
        let mut raw = b"ZFSSPRS1".to_vec();
        raw.extend_from_slice(&(image.len() as u64).to_le_bytes());
        let mut run: Option<(usize, usize)> = None;
        let flush = |run: &mut Option<(usize, usize)>, raw: &mut Vec<u8>| {
            if let Some((a, b)) = run.take() {
                raw.extend_from_slice(&(a as u64).to_le_bytes());
                raw.extend_from_slice(&((b - a) as u32).to_le_bytes());
                raw.extend_from_slice(&image[a..b]);
            }
        };
        for (i, sector) in image.chunks(512).enumerate() {
            let at = i * 512;
            if sector.iter().all(|&b| b == 0) {
                flush(&mut run, &mut raw);
            } else {
                match &mut run {
                    Some((_, end)) => *end = at + sector.len(),
                    None => run = Some((at, at + sector.len())),
                }
            }
        }
        flush(&mut run, &mut raw);
        let mut packed = (raw.len() as u64).to_le_bytes().to_vec();
        packed.extend_from_slice(&compress(Algo::Lz4, &raw).unwrap());
        let stem = path.file_stem().unwrap().to_str().unwrap();
        let out = out_dir.join(format!("zfs_{stem}.zimg"));
        println!("{stem}: {} raw -> {} packed", raw.len(), packed.len());
        std::fs::write(out, packed).unwrap();
    }
}

fn text(tag: &str, lines: usize) -> Vec<u8> {
    (0..lines)
        .flat_map(|i| format!("{tag} line {i:06}\n").into_bytes())
        .collect()
}

fn rnd(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (x >> 16) as u8
        })
        .collect()
}

fn mix() -> Vec<u8> {
    let mut out = Vec::new();
    for k in 0..8 {
        out.extend(rnd(k, 700));
        out.extend(vec![0u8; 3000]);
    }
    out
}

fn read_all(fs: &mut Zfs, dev: &mut dyn BlockDevice, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap_or_else(|e| panic!("open {path}: {e}"))
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("read {path}: {e}"));
    out
}

fn names(fs: &mut Zfs, dev: &mut dyn BlockDevice, path: &str) -> Vec<String> {
    let mut v: Vec<String> = fs
        .list_path(dev, path)
        .unwrap_or_else(|e| panic!("list {path}: {e}"))
        .into_iter()
        .map(|e| e.name)
        .collect();
    v.sort();
    v
}

fn xattrs(fs: &mut Zfs, dev: &mut dyn BlockDevice, path: &str) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = fs
        .xattrs(dev, path)
        .unwrap_or_else(|e| panic!("xattrs {path}: {e}"))
        .into_iter()
        .map(|x| (x.name, x.value))
        .collect();
    v.sort();
    v
}

fn open(name: &str) -> (Sparse, Zfs) {
    let mut dev = Sparse::load(name);
    assert!(zfs::probe(&mut dev).unwrap(), "{name} not probed as zfs");
    let fs = Zfs::open(&mut dev).unwrap_or_else(|e| panic!("open {name}: {e}"));
    (dev, fs)
}

fn members(names: &[&str]) -> Vec<Box<dyn BlockDevice>> {
    names
        .iter()
        .map(|n| Box::new(Sparse::load(n)) as Box<dyn BlockDevice>)
        .collect()
}

#[test]
fn probe_rejects_foreign_data() {
    let mut empty = Sparse {
        size: 64 << 20,
        chunks: HashMap::new(),
        pos: 0,
    };
    assert!(!zfs::probe(&mut empty).unwrap());
    assert!(Zfs::open(&mut empty).is_err());
    let mut tiny = Sparse {
        size: 4096,
        chunks: HashMap::new(),
        pos: 0,
    };
    assert!(!zfs::probe(&mut tiny).unwrap());
    let mut noise = empty.clone();
    for off in (0..noise.size).step_by(1 << 20) {
        noise.put(off, &rnd(off as u32, 4096));
    }
    assert!(!zfs::probe(&mut noise).unwrap());
    assert!(Zfs::open(&mut noise).is_err());
}

#[test]
fn single_root_tree() {
    let (mut dev, mut fs) = open("single");
    assert_eq!(fs.pool_name(), "tank");
    assert_eq!(fs.pool_version(), 5000);
    assert_eq!(fs.dataset(), "tank");
    assert!(fs.missing_devices().is_empty());
    assert_eq!(
        names(&mut fs, &mut dev, "/"),
        [
            "bigdir",
            "bigdn",
            "blk",
            "chr",
            "ci",
            "dir",
            "emb.txt",
            "fifo",
            "hard.txt",
            "hello.txt",
            "holes.bin",
            "link",
            "longlink",
            "middir",
            "norm",
            "own.txt",
            "rs512",
            "sock",
            "suid",
            "text.txt",
            "xsa",
            "zplv4"
        ]
    );
    let kinds: HashMap<String, EntryKind> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.kind))
        .collect();
    assert_eq!(kinds["blk"], EntryKind::Block);
    assert_eq!(kinds["chr"], EntryKind::Char);
    assert_eq!(kinds["fifo"], EntryKind::Fifo);
    assert_eq!(kinds["sock"], EntryKind::Socket);
    assert_eq!(kinds["link"], EntryKind::Symlink);
    assert_eq!(kinds["dir"], EntryKind::Dir);
    assert_eq!(kinds["xsa"], EntryKind::Dir);
    assert_eq!(kinds["hello.txt"], EntryKind::Regular);

    let hello = fs.lookup(&mut dev, "/hello.txt").unwrap().attrs;
    assert_eq!(hello.kind, EntryKind::Regular);
    assert_eq!((hello.mode, hello.uid, hello.gid), (0o644, 0, 0));
    assert_eq!(
        (hello.size, hello.nlink, hello.mtime),
        (10, 2, 1_000_000_000)
    );
    assert_ne!(hello.inode, 0);
    assert_eq!(
        fs.lookup(&mut dev, "hard.txt").unwrap().attrs.inode,
        hello.inode
    );
    assert_eq!(read_all(&mut fs, &mut dev, "/hello.txt"), b"hello zfs\n");
    assert_eq!(
        read_all(&mut fs, &mut dev, "dir/./sub/../sub/deep.txt"),
        b"deep\n"
    );
    assert_eq!(read_all(&mut fs, &mut dev, "/text.txt"), text("root", 3000));
    // Small enough, once compressed, to live inside its block pointer.
    assert_eq!(read_all(&mut fs, &mut dev, "/emb.txt"), vec![b'A'; 2000]);

    assert_eq!(fs.read_symlink(&mut dev, "/link").unwrap(), "hello.txt");
    assert_eq!(
        fs.read_symlink(&mut dev, "/longlink").unwrap(),
        "long/".repeat(60)
    );
    assert!(fs.read_symlink(&mut dev, "/hello.txt").is_err());
    let link = fs.lookup(&mut dev, "/link").unwrap().attrs;
    assert_eq!((link.kind, link.size), (EntryKind::Symlink, 9));

    let chr = fs.lookup(&mut dev, "/chr").unwrap().attrs;
    assert_eq!(chr.kind, EntryKind::Char);
    assert_eq!(fstool::fs::devnum::decode_devnum(chr.rdev), (5, 1));
    let blk = fs.lookup(&mut dev, "/blk").unwrap().attrs;
    assert_eq!(blk.kind, EntryKind::Block);
    assert_eq!(fstool::fs::devnum::decode_devnum(blk.rdev), (7, 300));
    assert_eq!(
        fs.lookup(&mut dev, "/fifo").unwrap().attrs.kind,
        EntryKind::Fifo
    );
    assert_eq!(
        fs.lookup(&mut dev, "/sock").unwrap().attrs.kind,
        EntryKind::Socket
    );
    assert_eq!(fs.lookup(&mut dev, "/suid").unwrap().attrs.mode, 0o4755);
    let own = fs.lookup(&mut dev, "/own.txt").unwrap().attrs;
    assert_eq!((own.mode, own.uid, own.gid), (0o640, 1000, 2000));
    let dir = fs.lookup(&mut dev, "/dir").unwrap().attrs;
    assert_eq!((dir.kind, dir.mode, dir.nlink), (EntryKind::Dir, 0o755, 3));
    assert!(dir.mtime > 1_700_000_000);

    assert!(fs.lookup(&mut dev, "/nope").is_err());
    assert!(fs.lookup(&mut dev, "/hello.txt/x").is_err());
    assert!(fs.open_file_reader(&mut dev, "/dir").is_err());
    assert!(fs.list_path(&mut dev, "/hello.txt").is_err());

    assert_eq!(
        xattrs(&mut fs, &mut dev, "/hello.txt"),
        [(
            "user.dirattr".to_string(),
            b"stored in the xattr directory".to_vec()
        )]
    );
    assert_eq!(
        xattrs(&mut fs, &mut dev, "/dir"),
        [("user.ondir".to_string(), b"yes".to_vec())]
    );
    assert!(xattrs(&mut fs, &mut dev, "/text.txt").is_empty());
}

#[test]
fn single_holes_and_seek() {
    let (mut dev, mut fs) = open("single");
    let attrs = fs.lookup(&mut dev, "/holes.bin").unwrap().attrs;
    assert_eq!(attrs.size, 5 << 20);
    // Three small extents in 5 MiB: nearly all of it is holes.
    assert!(attrs.blocks < 2048, "{} blocks", attrs.blocks);
    let data = read_all(&mut fs, &mut dev, "/holes.bin");
    assert_eq!(data.len(), 5 << 20);
    let mut want = vec![0u8; 5 << 20];
    want[..5].copy_from_slice(b"START");
    want[1 << 20..(1 << 20) + 6].copy_from_slice(b"MIDDLE");
    want[(5 << 20) - 3..].copy_from_slice(b"END");
    assert!(data == want);

    let mut r = fs.open_file_reader(&mut dev, "/holes.bin").unwrap();
    assert_eq!(fstool::fs::FileReadHandle::len(&r), 5 << 20);
    r.seek(SeekFrom::Start((1 << 20) - 2)).unwrap();
    let mut buf = [0u8; 10];
    r.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"\0\0MIDDLE\0\0");
    r.seek(SeekFrom::End(-3)).unwrap();
    let mut end = Vec::new();
    r.read_to_end(&mut end).unwrap();
    assert_eq!(end, b"END");
    assert_eq!(r.read(&mut buf).unwrap(), 0);
    r.seek(SeekFrom::Start(u64::MAX)).unwrap();
    assert_eq!(r.read(&mut buf).unwrap(), 0);
    assert!(r.seek(SeekFrom::Current(1)).is_err());
}

#[test]
fn single_directories_micro_and_fat_zap() {
    let (mut dev, mut fs) = open("single");
    // 40 short names: a microzap.
    let mid = names(&mut fs, &mut dev, "/middir");
    assert_eq!(mid.len(), 40);
    assert!((1..=40).all(|i| mid.contains(&format!("f{i}"))));
    // 300 names of 60 bytes: a fat ZAP spread over several leaves.
    let big = names(&mut fs, &mut dev, "/bigdir");
    assert_eq!(big.len(), 303);
    let target = fs.lookup(&mut dev, "/bigdir/target").unwrap().attrs;
    assert_eq!(target.nlink, 341);
    for i in 0..300 {
        let name = format!("entry-{i:05}-{}", "n".repeat(48));
        assert!(big.contains(&name));
        let a = fs
            .lookup(&mut dev, &format!("/bigdir/{name}"))
            .unwrap()
            .attrs;
        assert_eq!(a.inode, target.inode);
    }
    assert!(
        fs.lookup(&mut dev, &format!("/bigdir/entry-00300-{}", "n".repeat(48)))
            .is_err()
    );
    assert_eq!(read_all(&mut fs, &mut dev, "/middir/f17"), b"target\n");
    for e in fs.list_path(&mut dev, "/bigdir").unwrap() {
        assert_eq!(e.kind, EntryKind::Regular);
        assert!(e.size == 7 || e.name.starts_with("coll-"));
    }
    // Two names whose hashes agree in all 28 bits a directory ZAP keeps
    // (the CRC is linear, so they collide under any salt).
    assert_eq!(
        read_all(&mut fs, &mut dev, "/bigdir/coll-guezxztplx"),
        b"first\n"
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/bigdir/coll-yozbypahzx"),
        b"second\n"
    );
}

#[test]
fn single_child_datasets() {
    let (mut dev, mut fs) = open("single");
    // recordsize=512: 1000 lines fill 38 blocks under one indirect block,
    // and the marker at 700 MB needs four levels of them.
    let deep = fs.lookup(&mut dev, "/rs512/deep.bin").unwrap().attrs;
    assert_eq!(deep.size, 700_000_004);
    let mut r = fs.open_file_reader(&mut dev, "/rs512/deep.bin").unwrap();
    let head = text("rs512", 1000);
    let mut buf = vec![0u8; head.len() + 1000];
    r.read_exact(&mut buf).unwrap();
    assert_eq!(&buf[..head.len()], head);
    assert!(buf[head.len()..].iter().all(|&b| b == 0));
    r.seek(SeekFrom::Start(350_000_000)).unwrap();
    r.read_exact(&mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0));
    r.seek(SeekFrom::Start(699_999_990)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"\0\0\0\0\0\0\0\0\0\0DEEP");
    drop(r);

    // xattr=sa on a 512-byte dnode: the big value spills out of the bonus.
    assert_eq!(
        xattrs(&mut fs, &mut dev, "/xsa/f"),
        [
            ("user.big".to_string(), vec![b'B'; 300]),
            ("user.small".to_string(), b"v".to_vec())
        ]
    );
    assert_eq!(
        fs.read_symlink(&mut dev, "/xsa/longlink").unwrap(),
        "spill/".repeat(40)
    );
    assert_eq!(
        xattrs(&mut fs, &mut dev, "/xsa/longlink"),
        [("trusted.onlink".to_string(), b"l".to_vec())]
    );
    // dnodesize=2k: five 200-byte xattrs fit in the large dnode's bonus.
    let want: Vec<(String, Vec<u8>)> = (1..=5u8)
        .map(|i| (format!("user.k{i}"), vec![b'0' + i; 200]))
        .collect();
    assert_eq!(xattrs(&mut fs, &mut dev, "/bigdn/f"), want);
    assert_eq!(read_all(&mut fs, &mut dev, "/bigdn/f"), b"y\n");

    // Case-insensitive and normalising datasets hash names differently.
    assert_eq!(read_all(&mut fs, &mut dev, "/ci/File.TXT"), b"ci\n");
    let ci = names(&mut fs, &mut dev, "/ci");
    assert_eq!(ci.len(), 31);
    for n in &ci {
        fs.lookup(&mut dev, &format!("/ci/{n}")).unwrap();
    }
    assert_eq!(
        read_all(&mut fs, &mut dev, "/norm/caf\u{e9}.txt"),
        b"norm\n"
    );
    let norm = names(&mut fs, &mut dev, "/norm");
    assert_eq!(norm.len(), 31);
    for n in &norm {
        fs.lookup(&mut dev, &format!("/norm/{n}")).unwrap();
    }

    // ZPL version 4: attributes in a znode_phys, not system attributes.
    assert_eq!(
        names(&mut fs, &mut dev, "/zplv4"),
        ["chr", "d", "lnk", "longlnk", "old.txt"]
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/zplv4/old.txt"),
        b"legacy znode\n"
    );
    let old = fs.lookup(&mut dev, "/zplv4/old.txt").unwrap().attrs;
    assert_eq!((old.mode, old.size, old.nlink), (0o644, 13, 1));
    assert!(old.mtime > 1_700_000_000);
    assert_eq!(fs.read_symlink(&mut dev, "/zplv4/lnk").unwrap(), "old.txt");
    assert_eq!(
        fs.read_symlink(&mut dev, "/zplv4/longlnk").unwrap(),
        "legacy/".repeat(40)
    );
    assert_eq!(
        xattrs(&mut fs, &mut dev, "/zplv4/old.txt"),
        [("user.legacy".to_string(), b"dirbased".to_vec())]
    );
    let chr = fs.lookup(&mut dev, "/zplv4/chr").unwrap().attrs;
    assert_eq!(fstool::fs::devnum::decode_devnum(chr.rdev), (1, 3));
    assert_eq!(
        fs.lookup(&mut dev, "/zplv4/d").unwrap().attrs.kind,
        EntryKind::Dir
    );
}

#[test]
fn dataset_selection_and_listing() {
    let (mut dev, mut fs) = open("single");
    let all = fs.datasets(&mut dev).unwrap();
    let listed: Vec<&str> = all.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        listed,
        [
            "tank",
            "tank/bigdn",
            "tank/ci",
            "tank/norm",
            "tank/rs512",
            "tank/xsa",
            "tank/zplv4"
        ]
    );
    assert!(
        all.iter()
            .all(|d| d.kind == DatasetKind::Filesystem && !d.snapshot && !d.encrypted)
    );
    assert!(
        all.iter()
            .all(|d| d.creation_time > 1_700_000_000 && d.guid != 0)
    );

    fs.set_dataset(&mut dev, "tank/xsa").unwrap();
    assert_eq!(fs.dataset(), "tank/xsa");
    assert_eq!(names(&mut fs, &mut dev, "/"), ["f", "longlink"]);
    assert_eq!(read_all(&mut fs, &mut dev, "/f"), b"x\n");
    assert!(fs.set_dataset(&mut dev, "tank/missing").is_err());
    assert!(fs.set_dataset(&mut dev, "other").is_err());
    assert!(fs.set_dataset(&mut dev, "tank@nosnap").is_err());
    // A failed switch leaves the current dataset in place.
    assert_eq!(names(&mut fs, &mut dev, "/"), ["f", "longlink"]);

    let mut dev = Sparse::load("single");
    let mut fs = Zfs::open_with(
        &mut dev,
        Options {
            dataset: Some("tank/zplv4".into()),
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!(read_all(&mut fs, &mut dev, "old.txt"), b"legacy znode\n");
}

#[test]
fn filesystem_trait() {
    let (mut dev, mut fs) = open("single");
    let fs: &mut dyn Filesystem = &mut fs;
    let root = fs.list(&mut dev, Path::new("/")).unwrap();
    assert_eq!(root.len(), 22);
    let a = fs.getattr(&mut dev, Path::new("/own.txt")).unwrap();
    assert_eq!((a.uid, a.gid, a.size), (1000, 2000, 4));
    let mut s = String::new();
    fs.read_file(&mut dev, Path::new("/hello.txt"))
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "hello zfs\n");
    let mut h = fs.open_file_ro(&mut dev, Path::new("/text.txt")).unwrap();
    assert_eq!(h.len(), 51_000);
    h.seek(SeekFrom::Start(17 * 100)).unwrap();
    let mut line = [0u8; 17];
    h.read_exact(&mut line).unwrap();
    assert_eq!(&line, b"root line 000100\n");
    drop(h);
    assert_eq!(
        fs.read_symlink(&mut dev, Path::new("/link")).unwrap(),
        PathBuf::from("hello.txt")
    );
    let x = fs.list_xattrs(&mut dev, Path::new("/hello.txt")).unwrap();
    assert_eq!(x.len(), 1);
    assert_eq!(x[0].name, "user.dirattr");
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(st.block_size, 512);
    // A 64 MiB vdev offers a little under 48 MiB of space.
    assert!(st.total_bytes() > 40 << 20 && st.total_bytes() <= 64 << 20);
    assert!(st.free_bytes() < st.total_bytes() && st.free_bytes() > 30 << 20);
    assert!(st.inodes > 10);
    assert!(fs.remove(&mut dev, Path::new("/hello.txt")).is_err());
}

#[test]
fn every_compression_algorithm() {
    let (mut dev, mut fs) = open("algos");
    for (dir, feature) in [
        ("c_lzjb", None),
        ("c_zle", None),
        ("c_lz4", None),
        ("c_off", None),
        ("c_gzip1", Some(cfg!(feature = "gzip"))),
        ("c_gzip9", Some(cfg!(feature = "gzip"))),
        ("c_zstd", Some(cfg!(feature = "zstd"))),
        ("c_zstd19", Some(cfg!(feature = "zstd"))),
    ] {
        // Metadata is lz4 whatever the dataset's setting.
        assert_eq!(
            names(&mut fs, &mut dev, dir),
            ["data.txt", "mix.bin"],
            "{dir}"
        );
        if feature == Some(false) {
            let mut out = Vec::new();
            let err = fs
                .open_file_reader(&mut dev, &format!("{dir}/data.txt"))
                .unwrap()
                .read_to_end(&mut out)
                .unwrap_err()
                .to_string();
            assert!(err.contains("feature"), "{dir}: {err}");
            continue;
        }
        assert!(
            read_all(&mut fs, &mut dev, &format!("{dir}/data.txt")) == text(dir, 1000),
            "{dir}/data.txt"
        );
        assert!(
            read_all(&mut fs, &mut dev, &format!("{dir}/mix.bin")) == mix(),
            "{dir}/mix.bin"
        );
        // Compressing datasets store the text in under half its size.
        let blocks = fs
            .lookup(&mut dev, &format!("{dir}/data.txt"))
            .unwrap()
            .attrs
            .blocks;
        if dir == "c_off" || dir == "c_zle" {
            assert!(blocks >= 36, "{dir}: {blocks}");
        } else {
            assert!(blocks < 30, "{dir}: {blocks}");
        }
    }
}

#[test]
fn every_checksum_algorithm() {
    let (mut dev, mut fs) = open("algos");
    for k in [
        "fletcher2",
        "fletcher4",
        "sha256",
        "sha512",
        "skein",
        "edonr",
        "blake3",
    ] {
        let dir = format!("k_{k}");
        assert_eq!(names(&mut fs, &mut dev, &dir), ["d", "data.txt"], "{k}");
        assert!(
            read_all(&mut fs, &mut dev, &format!("{dir}/data.txt")) == text(&dir, 300),
            "{k}"
        );
        assert_eq!(
            read_all(&mut fs, &mut dev, &format!("{dir}/d/name.txt")),
            format!("{k}\n").into_bytes()
        );
    }
    assert_eq!(fs.datasets(&mut dev).unwrap().len(), 16);
}

/// A copy of `dev` with `len` bytes at vdev offset `off` (as `zdb` prints
/// DVAs: relative to the end of the front labels) overwritten.
fn smash(dev: &Sparse, off: u64, len: usize) -> Sparse {
    let mut bad = dev.clone();
    bad.put((4 << 20) + off, &vec![0xA5; len]);
    bad
}

#[test]
fn ditto_copies_cover_a_bad_block() {
    // `zdb -dddddd pond/copies2`: ditto.txt is one block,
    // L0 0:6c200:2400 0:1052600:2400.
    let want = text("ditto", 500);
    let dev = Sparse::load("extra");
    let mut first = smash(&dev, 0x6c200, 0x2400);
    let mut fs = Zfs::open(&mut first).unwrap();
    assert_eq!(read_all(&mut fs, &mut first, "/copies2/ditto.txt"), want);
    let mut second = smash(&dev, 0x1052600, 0x2400);
    let mut fs = Zfs::open(&mut second).unwrap();
    assert_eq!(read_all(&mut fs, &mut second, "/copies2/ditto.txt"), want);
    let mut both = smash(&first, 0x1052600, 0x2400);
    let mut fs = Zfs::open(&mut both).unwrap();
    let mut out = Vec::new();
    let err = fs
        .open_file_reader(&mut both, "/copies2/ditto.txt")
        .unwrap()
        .read_to_end(&mut out)
        .unwrap_err();
    assert!(err.to_string().contains("checksum"), "{err}");
    // Salvage mode returns the damaged bytes instead.
    let mut fs = Zfs::open_with(
        &mut both,
        Options {
            skip_checksums: true,
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!(
        read_all(&mut fs, &mut both, "/copies2/ditto.txt"),
        vec![0xA5; 9000]
    );
}

#[test]
fn gang_block() {
    // Written with metaslab_force_ganging=16384: `zdb` shows gang.txt as
    // one 102400-byte block behind a gang header with its own ditto copy
    // (L0 0:3de00:19800 0:103d200:800).
    let (mut dev, mut fs) = open("extra");
    assert!(read_all(&mut fs, &mut dev, "/gang/gang.txt") == text("gang", 6000));
    // Losing the first header falls back to the second.
    let mut bad = smash(&dev, 0x3de00, 512);
    let mut fs = Zfs::open(&mut bad).unwrap();
    assert!(read_all(&mut fs, &mut bad, "/gang/gang.txt") == text("gang", 6000));
}

#[cfg(feature = "zstd")]
#[test]
fn sixteen_mebibyte_blocks() {
    let (mut dev, mut fs) = open("extra");
    let attrs = fs.lookup(&mut dev, "/big/big.bin").unwrap().attrs;
    assert_eq!(attrs.size, 20 << 20);
    let line: Vec<u8> = b"big block pattern ".repeat(4)[..63]
        .iter()
        .copied()
        .chain([b'\n'])
        .collect();
    let mut want = Vec::with_capacity(20 << 20);
    for i in 0..20 {
        let mut mib = line.repeat(16384);
        mib[..16].copy_from_slice(format!("MiB{i:04}.........").as_bytes());
        want.extend(mib);
    }
    assert!(read_all(&mut fs, &mut dev, "/big/big.bin") == want);
    // Straddle the boundary between the two 16 MiB records.
    let mut r = fs.open_file_reader(&mut dev, "/big/big.bin").unwrap();
    r.seek(SeekFrom::Start((16 << 20) - 5)).unwrap();
    let mut buf = [0u8; 21];
    r.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"lock\nMiB0016.........");
}

#[test]
fn snapshots_and_clone() {
    let (mut dev, mut fs) = open("extra");
    assert_eq!(names(&mut fs, &mut dev, "/snap"), ["a.txt", "c.txt"]);
    assert_eq!(
        read_all(&mut fs, &mut dev, "/snap/a.txt"),
        b"version three\n"
    );
    assert_eq!(
        names(&mut fs, &mut dev, "/clone"),
        ["a.txt", "b.txt", "clone.txt"]
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/clone/a.txt"),
        b"clone version\n"
    );
    assert_eq!(read_all(&mut fs, &mut dev, "/clone/b.txt"), b"only in s1\n");
    assert_eq!(
        read_all(&mut fs, &mut dev, "/clone/clone.txt"),
        b"clone only\n"
    );

    fs.set_dataset(&mut dev, "pond/snap@s1").unwrap();
    assert_eq!(fs.dataset(), "pond/snap@s1");
    assert_eq!(names(&mut fs, &mut dev, "/"), ["a.txt", "b.txt"]);
    assert_eq!(read_all(&mut fs, &mut dev, "/a.txt"), b"version one\n");
    assert_eq!(read_all(&mut fs, &mut dev, "/b.txt"), b"only in s1\n");
    fs.set_dataset(&mut dev, "pond/snap@s2").unwrap();
    assert_eq!(names(&mut fs, &mut dev, "/"), ["a.txt", "c.txt"]);
    assert_eq!(read_all(&mut fs, &mut dev, "/a.txt"), b"version two\n");
    assert_eq!(read_all(&mut fs, &mut dev, "/c.txt"), b"new\n");

    let all = fs.datasets(&mut dev).unwrap();
    let get = |n: &str| {
        all.iter()
            .find(|d| d.name == n)
            .unwrap_or_else(|| panic!("{n}"))
    };
    // Guids as `zfs list -o guid` printed them.
    assert_eq!(get("pond").guid, 1099856903386510684);
    assert_eq!(get("pond/snap@s1").guid, 14082396714880682982);
    assert_eq!(get("pond/vol").guid, 868704689119348145);
    assert!(get("pond/snap@s1").snapshot && get("pond/snap@s2").snapshot);
    assert!(!get("pond/snap").snapshot);
    assert_eq!(get("pond/clone").origin.as_deref(), Some("pond/snap@s1"));
    assert_eq!(get("pond/snap").origin, None);
    assert_eq!(get("pond/vol").kind, DatasetKind::Volume);
    assert_eq!(get("pond/snap@s1").kind, DatasetKind::Filesystem);
    assert_eq!(all.len(), 9);
}

#[test]
fn zvol_as_a_file() {
    let (mut dev, mut fs) = open("extra");
    let mut want = vec![0u8; 1 << 20];
    let head = text("vol", 2000);
    want[..head.len()].copy_from_slice(&head);
    want[900_000..900_006].copy_from_slice(b"VOLEND");
    // In the parent's tree the volume is a regular file.
    let attrs = fs.lookup(&mut dev, "/vol").unwrap().attrs;
    assert_eq!((attrs.kind, attrs.size), (EntryKind::Regular, 1 << 20));
    assert!(read_all(&mut fs, &mut dev, "/vol") == want);
    assert!(fs.list_path(&mut dev, "/vol").is_err());
    assert!(fs.xattrs(&mut dev, "/vol").unwrap().is_empty());
    // Opened as the top dataset it sits in a one-entry directory.
    fs.set_dataset(&mut dev, "pond/vol").unwrap();
    let list = fs.list_path(&mut dev, "/").unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(
        (list[0].name.as_str(), list[0].kind, list[0].size),
        ("vol", EntryKind::Regular, 1 << 20)
    );
    assert_eq!(fs.lookup(&mut dev, "/").unwrap().attrs.kind, EntryKind::Dir);
    let mut r = fs.open_file_reader(&mut dev, "/vol").unwrap();
    r.seek(SeekFrom::Start(899_998)).unwrap();
    let mut buf = [0u8; 10];
    r.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"\0\0VOLEND\0\0");
}

fn raw_key() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

fn check_encrypted(fs: &mut Zfs, dev: &mut dyn BlockDevice, dir: &str, sa_xattrs: bool) {
    let mut listed = names(fs, dev, dir);
    listed.retain(|n| n != "child");
    assert_eq!(
        listed,
        ["dir", "lnk", "longlnk", "secret.txt", "sparse.bin"],
        "{dir}"
    );
    let base = dir.trim_start_matches('/');
    assert_eq!(
        read_all(fs, dev, &format!("{dir}/secret.txt")),
        format!("secret of {base}\n").into_bytes()
    );
    assert!(read_all(fs, dev, &format!("{dir}/dir/inner.txt")) == text("enc", 400));
    assert_eq!(
        fs.read_symlink(dev, &format!("{dir}/lnk")).unwrap(),
        "secret.txt"
    );
    assert_eq!(
        fs.read_symlink(dev, &format!("{dir}/longlnk")).unwrap(),
        "enc/".repeat(50)
    );
    assert_eq!(
        xattrs(fs, dev, &format!("{dir}/secret.txt")),
        [("user.enc".to_string(), b"hidden".to_vec())],
        "{dir} (sa xattrs: {sa_xattrs})"
    );
    let mut want = vec![0u8; 300_004];
    want[300_000..].copy_from_slice(b"TAIL");
    assert!(read_all(fs, dev, &format!("{dir}/sparse.bin")) == want);
    let a = fs.lookup(dev, &format!("{dir}/secret.txt")).unwrap().attrs;
    assert_eq!((a.mode, a.nlink), (0o644, 1));
}

#[test]
fn encrypted_datasets() {
    // Without keys the pool opens and the encrypted datasets are empty
    // directories.
    let (mut dev, mut fs) = open("crypt");
    assert_eq!(read_all(&mut fs, &mut dev, "/root.txt"), b"vault root\n");
    for d in [
        "enc_pass",
        "enc_raw",
        "enc_hex",
        "e_aes192ccm",
        "e_aes128gcm",
        "e_aes192gcm",
    ] {
        assert_eq!(fs.lookup(&mut dev, d).unwrap().attrs.kind, EntryKind::Dir);
        // Only child datasets show (themselves locked).
        let want: &[&str] = if d == "enc_pass" { &["child"] } else { &[] };
        assert_eq!(names(&mut fs, &mut dev, d), want, "{d}");
        assert!(fs.lookup(&mut dev, &format!("{d}/secret.txt")).is_err());
    }
    assert!(fs.set_dataset(&mut dev, "vault/enc_raw").is_err());
    let info = fs.datasets(&mut dev).unwrap();
    let enc: Vec<&str> = info
        .iter()
        .filter(|d| d.encrypted)
        .map(|d| d.name.as_str())
        .collect();
    assert_eq!(
        enc,
        [
            "vault/e_aes128gcm",
            "vault/e_aes192ccm",
            "vault/e_aes192gcm",
            "vault/enc_hex",
            "vault/enc_pass",
            "vault/enc_pass/child",
            "vault/enc_raw"
        ]
    );
    assert!(info.iter().all(|d| !d.key_loaded));

    // A wrong key of each form unlocks nothing.
    fs.add_key(&mut dev, Key::Passphrase("incorrect horse".into()))
        .unwrap();
    fs.add_key(&mut dev, Key::Raw([7; 32])).unwrap();
    fs.add_key(&mut dev, Key::Hex("00".repeat(32))).unwrap();
    fs.add_key(&mut dev, Key::Hex("not hex".into())).unwrap();
    assert!(fs.datasets(&mut dev).unwrap().iter().all(|d| !d.key_loaded));
    assert_eq!(names(&mut fs, &mut dev, "enc_pass"), ["child"]);
    assert!(names(&mut fs, &mut dev, "enc_pass/child").is_empty());

    // The raw key unlocks the four raw-keyed datasets (CCM and GCM, three
    // key sizes) and nothing else.
    fs.add_key(&mut dev, Key::Raw(raw_key())).unwrap();
    check_encrypted(&mut fs, &mut dev, "/enc_raw", false);
    assert_eq!(
        read_all(&mut fs, &mut dev, "/e_aes192ccm/s.txt"),
        b"suite aes-192-ccm\n"
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/e_aes128gcm/s.txt"),
        b"suite aes-128-gcm\n"
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/e_aes192gcm/s.txt"),
        b"suite aes-192-gcm\n"
    );
    assert!(fs.list_path(&mut dev, "enc_hex").unwrap().is_empty());
    assert_eq!(names(&mut fs, &mut dev, "enc_pass"), ["child"]);
    assert!(names(&mut fs, &mut dev, "enc_pass/child").is_empty());
    let loaded: Vec<String> = fs
        .datasets(&mut dev)
        .unwrap()
        .into_iter()
        .filter(|d| d.key_loaded)
        .map(|d| d.name)
        .collect();
    assert_eq!(
        loaded,
        [
            "vault/e_aes128gcm",
            "vault/e_aes192ccm",
            "vault/e_aes192gcm",
            "vault/enc_raw"
        ]
    );

    // All three key forms through the options API.
    let mut dev = Sparse::load("crypt");
    let mut fs = Zfs::open_with(
        &mut dev,
        Options {
            keys: vec![
                Key::Hex("a5".repeat(32)),
                Key::Passphrase("correct horse battery".into()),
                Key::Hex(raw_key().iter().map(|b| format!("{b:02x}")).collect()),
            ],
            ..Options::default()
        },
    )
    .unwrap();
    check_encrypted(&mut fs, &mut dev, "/enc_pass", true);
    check_encrypted(&mut fs, &mut dev, "/enc_hex", false);
    check_encrypted(&mut fs, &mut dev, "/enc_raw", false);
    // The child inherits its parent's wrapping key.
    assert_eq!(names(&mut fs, &mut dev, "/enc_pass/child"), ["c.txt"]);
    assert_eq!(
        read_all(&mut fs, &mut dev, "/enc_pass/child/c.txt"),
        b"inherited key\n"
    );
    assert!(
        fs.datasets(&mut dev)
            .unwrap()
            .iter()
            .all(|d| d.encrypted == d.key_loaded)
    );
    fs.set_dataset(&mut dev, "vault/enc_pass/child").unwrap();
    assert_eq!(read_all(&mut fs, &mut dev, "c.txt"), b"inherited key\n");
}

fn check_pop(fs: &mut Zfs, dev: &mut dyn BlockDevice, tag: &str) {
    let root = names(fs, dev, "/");
    for n in ["d", "lnk", "small.txt", "text.txt"] {
        assert!(root.iter().any(|x| x == n), "{tag}: {n}");
    }
    assert!(
        read_all(fs, dev, "/text.txt") == text(tag, 3000),
        "{tag} text"
    );
    assert_eq!(
        read_all(fs, dev, "/small.txt"),
        format!("small {tag}\n").into_bytes()
    );
    assert!(
        read_all(fs, dev, "/d/rnd.bin") == rnd(7, 20000),
        "{tag} rnd"
    );
    assert_eq!(fs.read_symlink(dev, "/lnk").unwrap(), "text.txt");
}

#[test]
fn mirror() {
    // Either half alone, or both in either order.
    for (first, rest) in [
        ("mir0", &[][..]),
        ("mir1", &[]),
        ("mir0", &["mir1"]),
        ("mir1", &["mir0"]),
    ] {
        let mut dev = Sparse::load(first);
        let mut fs = Zfs::open_with(
            &mut dev,
            Options {
                members: members(rest),
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(fs.pool_name(), "mir");
        assert_eq!(fs.missing_devices().len(), 1 - rest.len());
        check_pop(&mut fs, &mut dev, "mir");
    }
    // `zdb`: text.txt is L0 0:11a00:bc00. Damage it on one side and the
    // other side supplies it; alone, the damaged side fails its checksum.
    let mut bad = smash(&Sparse::load("mir0"), 0x11a00, 0xbc00);
    let mut fs = Zfs::open_with(
        &mut bad,
        Options {
            members: members(&["mir1"]),
            ..Options::default()
        },
    )
    .unwrap();
    check_pop(&mut fs, &mut bad, "mir");
    let mut fs = Zfs::open(&mut bad).unwrap();
    let mut out = Vec::new();
    assert!(
        fs.open_file_reader(&mut bad, "/text.txt")
            .unwrap()
            .read_to_end(&mut out)
            .is_err()
    );
}

/// Every way of choosing `k` of `n` items.
fn choose(n: usize, k: usize) -> Vec<Vec<usize>> {
    if k == 0 {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for first in 0..n {
        for mut rest in choose(first, k - 1) {
            rest.push(first);
            out.push(rest);
        }
    }
    out
}

/// A copy of `dev` whose data area (between the labels) is noise.
fn scrambled(dev: &Sparse) -> Sparse {
    let mut bad = dev.clone();
    for off in dev.used() {
        if off >= 4 << 20 && off < dev.size - (512 << 10) {
            bad.put(off, &rnd(off as u32, CHUNK));
        }
    }
    bad
}

fn raidz(tag: &str, n: usize, parity: usize) {
    let all: Vec<String> = (0..n).map(|i| format!("{tag}_{i}")).collect();
    let open_set = |present: &[usize], noisy: &[usize]| {
        let load = |i: usize| {
            let dev = Sparse::load(&all[i]);
            if noisy.contains(&i) {
                scrambled(&dev)
            } else {
                dev
            }
        };
        let dev = load(present[0]);
        let rest: Vec<Box<dyn BlockDevice>> = present[1..]
            .iter()
            .map(|&i| Box::new(load(i)) as Box<dyn BlockDevice>)
            .collect();
        (dev, rest)
    };
    // All members, handed over back to front.
    let order: Vec<usize> = (0..n).rev().collect();
    let (mut dev, rest) = open_set(&order, &[]);
    let mut fs = Zfs::open_with(
        &mut dev,
        Options {
            members: rest,
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!(fs.pool_name(), tag);
    assert!(fs.missing_devices().is_empty());
    check_pop(&mut fs, &mut dev, tag);
    let st = Filesystem::statfs(&mut fs, &mut dev).unwrap();
    assert!(st.total_bytes() > 60 << 20, "{}", st.total_bytes());

    // Any `parity` members missing: rebuilt from parity.
    for gone in 1..=parity {
        for missing in choose(n, gone) {
            let present: Vec<usize> = (0..n).filter(|i| !missing.contains(i)).collect();
            let (mut dev, rest) = open_set(&present, &[]);
            let mut fs = Zfs::open_with(
                &mut dev,
                Options {
                    members: rest,
                    ..Options::default()
                },
            )
            .unwrap_or_else(|e| panic!("{tag} without {missing:?}: {e}"));
            assert_eq!(fs.missing_devices().len(), gone);
            check_pop(&mut fs, &mut dev, tag);
        }
    }
    // One more than that cannot work.
    let present: Vec<usize> = (parity + 1..n).collect();
    let (mut dev, rest) = open_set(&present, &[]);
    assert!(
        Zfs::open_with(
            &mut dev,
            Options {
                members: rest,
                ..Options::default()
            }
        )
        .is_err()
    );

    // A member that is present but returns garbage is found out by the
    // checksums and reconstructed around.
    for noisy in 0..n {
        let order: Vec<usize> = (0..n).collect();
        let (mut dev, rest) = open_set(&order, &[noisy]);
        let mut fs = Zfs::open_with(
            &mut dev,
            Options {
                members: rest,
                ..Options::default()
            },
        )
        .unwrap_or_else(|e| panic!("{tag} with noisy {noisy}: {e}"));
        check_pop(&mut fs, &mut dev, tag);
    }
}

#[test]
fn raidz1() {
    raidz("rz1", 3, 1);
}

#[test]
fn raidz2_ashift12() {
    raidz("rz2", 4, 2);
}

#[test]
fn raidz3() {
    raidz("rz3", 5, 3);
}

#[test]
fn multiple_top_level_vdevs() {
    // Two data vdevs and a log device; the log is not needed.
    for (first, second) in [("multi0", "multi1"), ("multi1", "multi0")] {
        let mut dev = Sparse::load(first);
        let (pool, leaf) = zfs::member_identity(&mut dev).unwrap().unwrap();
        let (other_pool, other_leaf) = zfs::member_identity(&mut Sparse::load(second))
            .unwrap()
            .unwrap();
        assert_eq!(other_pool, pool);
        assert_ne!(other_leaf, leaf);
        let mut fs = Zfs::open_with(
            &mut dev,
            Options {
                members: members(&[second]),
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(fs.pool_name(), "multi");
        assert_eq!(fs.pool_guid(), pool);
        assert!(fs.missing_devices().is_empty());
        check_pop(&mut fs, &mut dev, "multi");
        for i in 1..=6 {
            assert!(
                read_all(&mut fs, &mut dev, &format!("/m{i}.txt")) == text(&format!("m{i}"), 800)
            );
        }
    }
    // With all three, and a stray device from another pool refused.
    let mut dev = Sparse::load("multi0");
    let mut fs = Zfs::open_with(
        &mut dev,
        Options {
            members: members(&["multi_log", "multi1"]),
            ..Options::default()
        },
    )
    .unwrap();
    check_pop(&mut fs, &mut dev, "multi");
    let err = Zfs::open_with(
        &mut dev,
        Options {
            members: members(&["multi1", "mir0"]),
            ..Options::default()
        },
    )
    .err()
    .expect("foreign member accepted");
    assert!(err.to_string().contains("different pool"), "{err}");

    // One data vdev alone: either the open fails naming the missing
    // device, or it succeeds and reports it.
    let mut dev = Sparse::load("multi0");
    match Zfs::open(&mut dev) {
        Ok(fs) => assert_eq!(fs.missing_devices().len(), 1),
        Err(e) => assert!(e.to_string().contains("not"), "{e}"),
    }
    // The log device alone holds no data vdev.
    let mut log = Sparse::load("multi_log");
    assert!(zfs::probe(&mut log).unwrap());
    assert!(Zfs::open(&mut log).is_err());
}

#[test]
fn unreadable_layouts_are_named() {
    let mut draid = Sparse::load("draid0");
    assert!(zfs::probe(&mut draid).unwrap());
    let err = Zfs::open(&mut draid)
        .err()
        .expect("dRAID opened")
        .to_string();
    assert!(
        err.contains("dRAID") && err.contains("org.openzfs:draid"),
        "{err}"
    );
    let mut cache = Sparse::load("cached");
    let err = Zfs::open(&mut cache)
        .err()
        .expect("cache device opened")
        .to_string();
    assert!(err.contains("L2ARC"), "{err}");
}

/// Walk the whole tree, reading (the start of) everything. Returns the
/// number of objects that could be read.
fn crawl(fs: &mut Zfs, dev: &mut dyn BlockDevice, dir: &str, depth: usize, seen: &mut usize) {
    if depth > 6 || *seen > 600 {
        return;
    }
    let Ok(entries) = fs.list_path(dev, dir) else {
        return;
    };
    for e in entries {
        *seen += 1;
        if *seen > 600 {
            return;
        }
        let path = format!("{dir}/{}", e.name);
        let _ = fs.lookup(dev, &path);
        let _ = fs.xattrs(dev, &path);
        match e.kind {
            EntryKind::Dir => crawl(fs, dev, &path, depth + 1, seen),
            EntryKind::Symlink => {
                let _ = fs.read_symlink(dev, &path);
            }
            EntryKind::Regular => {
                if let Ok(mut r) = fs.open_file_reader(dev, &path) {
                    let mut buf = vec![0u8; 70_000];
                    let _ = r.read(&mut buf);
                    let _ = r.seek(SeekFrom::End(-100));
                    let _ = r.read(&mut buf);
                }
            }
            _ => {}
        }
    }
}

fn poke(dev: &mut Sparse, opts: Options) {
    let _ = zfs::probe(dev);
    if let Ok(mut fs) = Zfs::open_with(dev, opts) {
        let _ = fs.datasets(dev);
        let mut seen = 0;
        crawl(&mut fs, dev, "", 0, &mut seen);
        let _ = fs.set_dataset(dev, "pond/snap@s1");
        let _ = fs.set_dataset(dev, "pond/vol");
        let _ = fs.set_dataset(dev, "vault/enc_pass/child");
        let _ = fs.list_path(dev, "/");
    }
}

fn keys() -> Vec<Key> {
    vec![Key::Raw(raw_key()), Key::Hex("a5".repeat(32))]
}

#[test]
fn truncated_images_do_not_panic() {
    for name in ["single", "extra", "crypt", "old1"] {
        let dev = Sparse::load(name);
        let mut cuts: Vec<u64> = vec![0, 1, 511, 512, 4096, 16 << 10, 128 << 10, 256 << 10];
        cuts.extend((1..32).map(|i| i * (2 << 20) + 777));
        cuts.extend(dev.used().iter().step_by(11).map(|o| o + 100));
        for cut in cuts {
            let mut short = dev.truncated(cut.min(dev.size));
            poke(
                &mut short,
                Options {
                    keys: keys(),
                    ..Options::default()
                },
            );
        }
    }
}

#[test]
fn corrupted_images_do_not_panic() {
    // With checksums enforced, damage shows up as checksum failures and
    // ditto fallbacks; with them skipped, the damaged bytes reach every
    // parser and decompressor.
    for (name, step) in [
        ("single", 3),
        ("extra", 5),
        ("algos", 7),
        ("crypt", 5),
        ("old28", 3),
    ] {
        let dev = Sparse::load(name);
        let used = dev.used();
        for (round, &off) in used.iter().step_by(step).enumerate() {
            for skip in [false, true] {
                let mut bad = dev.clone();
                let seed = (off as u32) ^ (round as u32) << 20;
                let noise = rnd(seed, 64);
                // A burst, a single flipped bit and a wiped sector.
                bad.put(off + u64::from(noise[0]) * 8, &noise[..24]);
                let at = off + 2048 + u64::from(noise[1]);
                let mut byte = [0u8; 1];
                bad.seek(SeekFrom::Start(at)).unwrap();
                bad.read_exact(&mut byte).unwrap();
                bad.put(at, &[byte[0] ^ (1 << (noise[2] & 7))]);
                if round % 4 == 0 {
                    bad.put(off + 512, &[0xff; 512]);
                }
                poke(
                    &mut bad,
                    Options {
                        keys: keys(),
                        skip_checksums: skip,
                        ..Options::default()
                    },
                );
            }
        }
    }
}

#[test]
fn corrupted_raidz_members_do_not_panic() {
    let devs: Vec<Sparse> = (0..3).map(|i| Sparse::load(&format!("rz1_{i}"))).collect();
    for victim in 0..3 {
        for (round, &off) in devs[victim].used().iter().step_by(4).enumerate() {
            let mut set = devs.clone();
            set[victim].put(off + 100, &rnd(round as u32, 300));
            // Also drop one of the other members on alternate rounds.
            let mut rest: Vec<Box<dyn BlockDevice>> = Vec::new();
            let mut first = set.remove(0);
            for (i, d) in set.into_iter().enumerate() {
                if round % 2 == 0 || i != round % 2 {
                    rest.push(Box::new(d));
                }
            }
            poke(
                &mut first,
                Options {
                    members: rest,
                    skip_checksums: round % 3 == 0,
                    ..Options::default()
                },
            );
        }
    }
}

fn check_old(name: &str, tag: &str, version: u64) {
    let (mut dev, mut fs) = open(name);
    assert_eq!(fs.pool_version(), version);
    assert_eq!(
        names(&mut fs, &mut dev, "/"),
        ["chr", "d", "f.txt", "hard", "lnk", "longlnk"]
    );
    assert_eq!(read_all(&mut fs, &mut dev, "/f.txt"), b"old pool\n");
    assert!(read_all(&mut fs, &mut dev, "/d/e/t.txt") == text(tag, 500));
    assert_eq!(fs.read_symlink(&mut dev, "/lnk").unwrap(), "f.txt");
    assert_eq!(
        fs.read_symlink(&mut dev, "/longlnk").unwrap(),
        "old/".repeat(50)
    );
    let f = fs.lookup(&mut dev, "/f.txt").unwrap().attrs;
    assert_eq!(
        (f.kind, f.mode, f.nlink, f.size),
        (EntryKind::Regular, 0o644, 2, 9)
    );
    assert!(f.mtime > 1_700_000_000);
    let chr = fs.lookup(&mut dev, "/chr").unwrap().attrs;
    assert_eq!(chr.kind, EntryKind::Char);
    assert_eq!(fstool::fs::devnum::decode_devnum(chr.rdev), (4, 64));
    assert_eq!(
        xattrs(&mut fs, &mut dev, "/f.txt"),
        [("user.old".to_string(), b"attr".to_vec())]
    );
    let kinds: HashMap<String, EntryKind> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.kind))
        .collect();
    assert_eq!(kinds["d"], EntryKind::Dir);
    assert_eq!(kinds["lnk"], EntryKind::Symlink);
    assert_eq!(kinds["hard"], EntryKind::Regular);
}

#[test]
fn pool_version_28() {
    // The last pre-feature-flag version: lzjb metadata, no embedded
    // block pointers, ZPL 5.
    check_old("old28", "o28", 28);
    let (mut dev, mut fs) = open("old28");
    fs.set_dataset(&mut dev, "o28@s").unwrap();
    assert_eq!(read_all(&mut fs, &mut dev, "/f.txt"), b"old pool\n");
}

#[test]
fn pool_version_1() {
    // The first pool version: ZPL 2 with znode_phys attributes, no ditto
    // blocks, no gang-block or hole-birth refinements.
    check_old("old1", "o1", 1);
}

#[test]
fn handle_is_send() {
    fn is_send<T: Send>() {}
    is_send::<Zfs>();
    is_send::<Options>();
}

/// A ZAP only moves its pointer table out of the header block past some
/// 400 000 entries, too big a pool to commit. Verified by hand against a
/// pool made in the fixture container (`zdb` showed `zt_blk: 2050,
/// zt_numblks: 2, zt_shift: 12`, 3984 leaf blocks):
///
/// ```text
/// truncate -s 1G bigzap.img
/// zpool create -O redundant_metadata=none -O mountpoint=/mnt/bz bz $PWD/bigzap.img
/// mkdir /mnt/bz/big; echo t > /mnt/bz/big/target
/// python3 -c 'import os
/// for i in range(450000): os.link("/mnt/bz/big/target", "/mnt/bz/big/n%06d" % i)'
/// zpool export bz
/// ZFS_BIGZAP_IMAGE=bigzap.img cargo test --release --test zfs huge_directory -- --ignored
/// ```
#[test]
#[ignore]
fn huge_directory() {
    let path = std::env::var("ZFS_BIGZAP_IMAGE").expect("ZFS_BIGZAP_IMAGE");
    let mut dev = fstool::block::FileBackend::open_read_only(Path::new(&path)).unwrap();
    let mut fs = Zfs::open(&mut dev).unwrap();
    let count: usize = std::env::var("ZFS_BIGZAP_COUNT")
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(450_000);
    let list = fs.list_path(&mut dev, "/big").unwrap();
    assert_eq!(list.len(), count + 1);
    let mut seen: Vec<bool> = vec![false; count];
    for e in &list {
        if let Some(i) = e
            .name
            .strip_prefix('n')
            .and_then(|n| n.parse::<usize>().ok())
        {
            assert!(!seen[i], "{} listed twice", e.name);
            seen[i] = true;
        }
    }
    assert!(seen.iter().all(|&s| s));
    for i in (0..count).step_by(7) {
        fs.lookup(&mut dev, &format!("/big/n{i:06}")).unwrap();
    }
    assert!(fs.lookup(&mut dev, &format!("/big/n{count:06}")).is_err());
}

/// The big-endian pool: FreeBSD 14.5-RELEASE powerpc64 (OpenZFS 2.2.9).
fn open_be() -> (Sparse, Zfs) {
    let mut dev = Sparse::load("bepool");
    let fs = Zfs::open_with(
        &mut dev,
        Options {
            keys: vec![
                Key::Raw([b'k'; 32]),
                Key::Passphrase("correct horse battery".into()),
            ],
            ..Options::default()
        },
    )
    .unwrap();
    (dev, fs)
}

#[test]
fn big_endian_pool_tree() {
    let (mut dev, mut fs) = open_be();
    assert!(fs.is_big_endian());
    assert!(!open("single").1.is_big_endian());
    assert_eq!(fs.pool_name(), "bepool");
    let root = names(&mut fs, &mut dev, "/");
    for n in [
        "bigdir",
        "chr",
        "dir",
        "emb.txt",
        "fifo",
        "hard.txt",
        "hello.txt",
        "holes.bin",
        "link",
        "longlink",
        "middir",
        "own.txt",
        "text.txt",
        "vol",
        "xsa",
    ] {
        assert!(root.iter().any(|x| x == n), "{n}");
    }
    assert_eq!(
        read_all(&mut fs, &mut dev, "/hello.txt"),
        b"hello big endian\n"
    );
    assert_eq!(read_all(&mut fs, &mut dev, "/dir/sub/deep.txt"), b"deep\n");
    assert!(read_all(&mut fs, &mut dev, "/text.txt") == text("be", 1500));
    assert_eq!(read_all(&mut fs, &mut dev, "/emb.txt"), vec![b'A'; 2000]);
    let hello = fs.lookup(&mut dev, "/hello.txt").unwrap().attrs;
    assert_eq!((hello.mode, hello.nlink, hello.size), (0o644, 2, 17));
    // `touch -t 200109090146.40` in the live CD's UTC.
    assert_eq!(hello.mtime, 1_000_000_000);
    let own = fs.lookup(&mut dev, "/own.txt").unwrap().attrs;
    assert_eq!((own.mode, own.uid, own.gid), (0o640, 1000, 2000));
    assert_eq!(fs.read_symlink(&mut dev, "/link").unwrap(), "hello.txt");
    assert_eq!(
        fs.read_symlink(&mut dev, "/longlink").unwrap(),
        "long/".repeat(60)
    );
    // FreeBSD keeps its own dev_t (0x501 here) in the rdev attribute.
    let chr = fs.lookup(&mut dev, "/chr").unwrap().attrs;
    assert_eq!(chr.kind, EntryKind::Char);
    assert_eq!(fstool::fs::devnum::decode_devnum(chr.rdev), (5, 1));
    assert_eq!(
        fs.lookup(&mut dev, "/fifo").unwrap().attrs.kind,
        EntryKind::Fifo
    );
    // FreeBSD stores user-namespace attributes without a prefix.
    assert_eq!(
        xattrs(&mut fs, &mut dev, "/hello.txt"),
        [("battr".to_string(), b"be value".to_vec())]
    );

    let mut want = vec![0u8; 5 << 20];
    want[..5].copy_from_slice(b"START");
    want[1 << 20..(1 << 20) + 6].copy_from_slice(b"MIDDLE");
    want[(5 << 20) - 3..].copy_from_slice(b"END");
    assert!(read_all(&mut fs, &mut dev, "/holes.bin") == want);

    // Microzap and fat ZAP, with hashed lookups.
    assert_eq!(names(&mut fs, &mut dev, "/middir").len(), 40);
    let big = names(&mut fs, &mut dev, "/bigdir");
    assert_eq!(big.len(), 301);
    for i in (0..300).step_by(3) {
        let name = format!("entry-{i:05}-{}", "n".repeat(48));
        assert_eq!(
            read_all(&mut fs, &mut dev, &format!("/bigdir/{name}")),
            b"target\n"
        );
    }
    assert!(fs.lookup(&mut dev, "/bigdir/entry-00300-x").is_err());
    assert_eq!(
        fs.lookup(&mut dev, "/bigdir/target").unwrap().attrs.nlink,
        341
    );
}

#[test]
fn big_endian_pool_datasets() {
    let (mut dev, mut fs) = open_be();
    for (dir, enabled) in [
        ("c_lzjb", true),
        ("c_zle", true),
        ("c_lz4", true),
        ("c_off", true),
        ("c_gzip6", cfg!(feature = "gzip")),
        ("c_zstd", cfg!(feature = "zstd")),
    ] {
        if enabled {
            assert!(
                read_all(&mut fs, &mut dev, &format!("{dir}/data.txt")) == text(dir, 1000),
                "{dir}"
            );
        }
    }
    for k in [
        "fletcher2",
        "fletcher4",
        "sha256",
        "sha512",
        "skein",
        "edonr",
        "blake3",
    ] {
        let dir = format!("k_{k}");
        assert!(
            read_all(&mut fs, &mut dev, &format!("{dir}/data.txt")) == text(&dir, 300),
            "{k}"
        );
        assert_eq!(
            read_all(&mut fs, &mut dev, &format!("{dir}/d/name.txt")),
            format!("{k}\n").into_bytes()
        );
    }
    // Four levels of indirect blocks.
    let mut r = fs.open_file_reader(&mut dev, "/rs512/deep.bin").unwrap();
    let head = text("rs512", 1000);
    let mut buf = vec![0u8; head.len()];
    r.read_exact(&mut buf).unwrap();
    assert!(buf == head);
    r.seek(SeekFrom::Start(699_999_998)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"\0\0DEEP");
    drop(r);
    // SA xattrs in a spill block and in a large dnode.
    assert_eq!(
        xattrs(&mut fs, &mut dev, "/xsa/f"),
        [
            ("big".to_string(), vec![b'B'; 300]),
            ("small".to_string(), b"v".to_vec())
        ]
    );
    assert_eq!(
        fs.read_symlink(&mut dev, "/xsa/longlink").unwrap(),
        "spill/".repeat(40)
    );
    let want: Vec<(String, Vec<u8>)> = (1..=5u8)
        .map(|i| (format!("k{i}"), vec![b'0' + i; 200]))
        .collect();
    assert_eq!(xattrs(&mut fs, &mut dev, "/bigdn/f"), want);
    // Gang block (vfs.zfs.metaslab.force_ganging=16384).
    assert!(read_all(&mut fs, &mut dev, "/gang/gang.txt") == text("gang", 6000));
    // Snapshot, clone, volume.
    assert_eq!(read_all(&mut fs, &mut dev, "/snap/a.txt"), b"version two\n");
    assert_eq!(
        names(&mut fs, &mut dev, "/clone"),
        ["a.txt", "b.txt", "clone.txt"]
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/clone/a.txt"),
        b"version one\n"
    );
    let vol = read_all(&mut fs, &mut dev, "/vol");
    assert_eq!(vol.len(), 1 << 20);
    let head = text("vol", 2000);
    assert!(vol[..head.len()] == head[..]);
    // Encryption: raw key with AES-256-GCM, passphrase with AES-128-CCM.
    assert_eq!(
        read_all(&mut fs, &mut dev, "/enc_raw/secret.txt"),
        b"secret of enc_raw\n"
    );
    assert!(read_all(&mut fs, &mut dev, "/enc_raw/dir/inner.txt") == text("enc", 400));
    assert_eq!(
        fs.read_symlink(&mut dev, "/enc_raw/lnk").unwrap(),
        "secret.txt"
    );
    assert_eq!(
        fs.read_symlink(&mut dev, "/enc_raw/longlnk").unwrap(),
        "enc/".repeat(50)
    );
    assert_eq!(
        xattrs(&mut fs, &mut dev, "/enc_raw/secret.txt"),
        [("enc".to_string(), b"hidden".to_vec())]
    );
    assert_eq!(
        read_all(&mut fs, &mut dev, "/enc_pass/secret.txt"),
        b"secret of enc_pass\n"
    );
    assert!(read_all(&mut fs, &mut dev, "/enc_pass/dir/inner.txt") == text("enc", 400));
    assert_eq!(
        fs.read_symlink(&mut dev, "/enc_pass/longlnk").unwrap(),
        "enc/".repeat(50)
    );

    let all = fs.datasets(&mut dev).unwrap();
    assert_eq!(all.len(), 24);
    let get = |n: &str| {
        all.iter()
            .find(|d| d.name == n)
            .unwrap_or_else(|| panic!("{n}"))
    };
    assert!(get("bepool/snap@s1").snapshot);
    assert_eq!(
        get("bepool/clone").origin.as_deref(),
        Some("bepool/snap@s1")
    );
    assert_eq!(get("bepool/vol").kind, DatasetKind::Volume);
    assert!(get("bepool/enc_raw").key_loaded && get("bepool/enc_pass").key_loaded);
    fs.set_dataset(&mut dev, "bepool/snap@s1").unwrap();
    assert_eq!(read_all(&mut fs, &mut dev, "/b.txt"), b"only in s1\n");
}

#[test]
fn big_endian_raidz() {
    let load = |i: usize| Sparse::load(&format!("berz{i}"));
    for missing in [None, Some(0), Some(1), Some(2)] {
        let present: Vec<usize> = (0..3).filter(|i| Some(*i) != missing).collect();
        let mut dev = load(present[0]);
        let rest: Vec<Box<dyn BlockDevice>> = present[1..]
            .iter()
            .map(|&i| Box::new(load(i)) as Box<dyn BlockDevice>)
            .collect();
        let mut fs = Zfs::open_with(
            &mut dev,
            Options {
                members: rest,
                ..Options::default()
            },
        )
        .unwrap_or_else(|e| panic!("berz without {missing:?}: {e}"));
        assert!(fs.is_big_endian());
        assert_eq!(fs.pool_name(), "berz");
        assert!(read_all(&mut fs, &mut dev, "/text.txt") == text("rz", 3000));
        assert_eq!(read_all(&mut fs, &mut dev, "/small.txt"), b"small rz\n");
        assert_eq!(fs.read_symlink(&mut dev, "/lnk").unwrap(), "text.txt");
    }
}

#[test]
fn corrupted_big_endian_pool_does_not_panic() {
    let dev = Sparse::load("bepool");
    for (round, &off) in dev.used().iter().step_by(9).enumerate() {
        let mut bad = dev.clone();
        bad.put(off + 7 * (round as u64 % 500), &rnd(round as u32, 40));
        poke(
            &mut bad,
            Options {
                keys: vec![Key::Raw([b'k'; 32])],
                skip_checksums: round % 2 == 0,
                ..Options::default()
            },
        );
    }
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = Sparse::load("single");
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Zfs);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "zfs");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
