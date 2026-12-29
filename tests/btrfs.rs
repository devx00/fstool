#![cfg(feature = "btrfs")]
//! Btrfs reader tests.
//!
//! The `tests/btrfs_*.pack.zst` fixtures were made by
//! `tests/btrfs_mkfixtures.sh` in a privileged `debian:trixie-slim`
//! container: btrfs-progs v6.14 (`mkfs.btrfs`, `btrfs subvolume`), the
//! btrfs driver of Linux 6.8.0-100-generic for everything mounted, attr
//! 2.5.2. The script holds the exact commands. Summary:
//!
//! - `codecs`: `mkfs.btrfs -L codecs`; loop mount; files written under
//!   `compress-force=zlib|lzo|zstd` and `compress=no`, rewritten in the
//!   middle, `fallocate`d, truncated, `mknod`, `setfattr`, `chown`.
//! - `small`: `mkfs.btrfs -n 4096 -m single -d single --csum xxhash
//!   -O ^no-holes,^skinny-metadata,^free-space-tree`; 2500 files in one
//!   directory (a three-level tree) and a 150-extent file.
//! - `mixed`: `mkfs.btrfs -M --csum sha256 --rootdir src --shrink`.
//! - `blake`: `mkfs.btrfs -n 65536 --csum blake2 -O block-group-tree
//!   --compress zstd --rootdir src --shrink`.
//! - `subvol`: `btrfs subvolume create|snapshot [-r]|set-default`.
//! - `log`: the image file copied while mounted, right after an `fsync`.
//! - `dup`, `raid0` (3 devices), `raid1` (2), `raid1c3` (3), `raid1c4`
//!   (4), `raid10` (4), `raid5` (3), `raid6` (4): `mkfs.btrfs -d P -m P`
//!   on 256 MiB loop devices, mounted, populated.
//!
//! A pack is the zstd of: `"FSTPACK1"`, device count, then per device
//! its size, block count and every non-zero 4 KiB block with its offset.
//! File contents come from the generators below, which the script
//! mirrors in Python.

use fstool::block::MemoryBackend;
use fstool::fs::btrfs::Btrfs;
use fstool::inspect::{self, FsKind};

const SUPER: usize = 65536;

#[test]
fn magic_alone_is_not_a_valid_volume() {
    let mut bytes = vec![0; SUPER + 4096];
    bytes[SUPER + 64..SUPER + 72].copy_from_slice(b"_BHRfS_M");
    bytes[SUPER + 48..SUPER + 56].copy_from_slice(&(SUPER as u64).to_le_bytes());
    let mut dev = MemoryBackend::from_bytes(bytes.clone());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Btrfs);
    assert!(fstool::fs::btrfs::probe(&mut dev).unwrap());
    let err = Btrfs::open(&mut dev).err().unwrap();
    assert!(err.to_string().contains("checksum"));
    // An incompatible feature this reader does not know (bit 40).
    bytes[SUPER + 188 + 5] = 1;
    let crc = fstool::crc::crc32c(&bytes[SUPER + 32..]);
    bytes[SUPER..SUPER + 4].copy_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        Btrfs::open(&mut MemoryBackend::from_bytes(bytes)),
        Err(fstool::Error::Unsupported(_))
    ));
    let mut short = MemoryBackend::from_bytes(vec![0; 4096]);
    assert!(!fstool::fs::btrfs::probe(&mut short).unwrap());
}

#[cfg(all(feature = "gzip", feature = "lzo", feature = "zstd"))]
mod fixtures {
    use fstool::block::BlockDevice;
    use fstool::compression::{Algo, decompress};
    use fstool::fs::btrfs::{self, Btrfs, Checksum, Options, SubvolumeSelector, TOP_LEVEL};
    use fstool::fs::devnum::encode_devnum;
    use fstool::fs::{EntryKind, Filesystem};
    use std::collections::BTreeMap;
    use std::io::{self, Read, Seek, SeekFrom, Write};
    use std::path::Path;

    const BLOCK: usize = 4096;

    /// A device image holding only its non-zero blocks.
    #[derive(Clone)]
    struct Sparse {
        size: u64,
        blocks: BTreeMap<u64, Vec<u8>>,
        pos: u64,
    }

    impl Read for Sparse {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let within = (self.pos % BLOCK as u64) as usize;
            let n = buf
                .len()
                .min(BLOCK - within)
                .min(self.size.saturating_sub(self.pos) as usize);
            match self.blocks.get(&(self.pos - within as u64)) {
                Some(block) => buf[..n].copy_from_slice(&block[within..within + n]),
                None => buf[..n].fill(0),
            }
            self.pos += n as u64;
            Ok(n)
        }
    }
    impl Write for Sparse {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("read-only fixture"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Seek for Sparse {
        fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
            let SeekFrom::Start(pos) = from else {
                return Err(io::Error::other("only absolute seeks"));
            };
            self.pos = pos;
            Ok(pos)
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

    fn pack(name: &str) -> Vec<Sparse> {
        let path = format!("{}/tests/btrfs_{name}.pack.zst", env!("CARGO_MANIFEST_DIR"));
        let raw = decompress(Algo::Zstd, &std::fs::read(path).unwrap(), 64 << 20).unwrap();
        assert_eq!(&raw[..8], b"FSTPACK1");
        let u32_at = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
        let mut at = 12;
        let mut devs = Vec::new();
        for _ in 0..u32_at(8) {
            let mut dev = Sparse {
                size: u64_at(at),
                blocks: BTreeMap::new(),
                pos: 0,
            };
            let count = u32_at(at + 8);
            at += 12;
            for _ in 0..count {
                dev.blocks
                    .insert(u64_at(at), raw[at + 8..at + 8 + BLOCK].to_vec());
                at += 8 + BLOCK;
            }
            devs.push(dev);
        }
        assert_eq!(at, raw.len());
        devs
    }

    fn single(name: &str) -> Sparse {
        let mut devs = pack(name);
        assert_eq!(devs.len(), 1);
        devs.remove(0)
    }

    fn text(seed: u32, len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while out.len() < len {
            out.extend_from_slice(
                format!("seed {seed:05} line {i:09} the quick brown fox jumps over the dog.\n")
                    .as_bytes(),
            );
            i += 1;
        }
        out.truncate(len);
        out
    }

    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
        let mut out = Vec::new();
        while out.len() < len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.extend_from_slice(&x.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    fn mixed(seed: u64, len: usize) -> Vec<u8> {
        let random = noise(seed, (len / 64 + 1) * 4);
        let mut out = Vec::new();
        let mut i = 0;
        while out.len() < len {
            let hex: String = random[i * 4..i * 4 + 4]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            out.extend_from_slice(
                format!(
                    "mixed {seed:05} {hex} row {i:09} lorem ipsum dolor sit amet consectetur\n"
                )
                .as_bytes(),
            );
            i += 1;
        }
        out.truncate(len);
        out
    }

    fn read(fs: &Btrfs, dev: &mut dyn BlockDevice, path: &str) -> Vec<u8> {
        let mut out = Vec::new();
        fs.open_file_reader(dev, path)
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    fn names(fs: &Btrfs, dev: &mut dyn BlockDevice, path: &str) -> Vec<String> {
        let mut names: Vec<_> = fs
            .list_path(dev, path)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        names.sort();
        names
    }

    /// Splice `patch` into `base` at `at`.
    fn patched(mut base: Vec<u8>, at: usize, patch: &[u8]) -> Vec<u8> {
        base[at..at + patch.len()].copy_from_slice(patch);
        base
    }

    /// The files `populate` in the fixture script writes.
    fn check_populated(fs: &Btrfs, dev: &mut dyn BlockDevice) {
        assert_eq!(names(fs, dev, "/"), ["big.txt", "dir", "link", "noise.bin"]);
        assert_eq!(read(fs, dev, "/big.txt"), text(1, 448000));
        assert_eq!(read(fs, dev, "/noise.bin"), noise(2, 20000));
        assert_eq!(read(fs, dev, "/dir/small.txt"), text(3, 900));
        assert_eq!(read(fs, dev, "/dir/sub/hello"), b"hello\n");
        assert_eq!(fs.read_symlink(dev, "/link").unwrap(), "dir/small.txt");
    }

    #[test]
    fn compressed_inline_regular_and_partial_extents() {
        let mut dev = single("codecs");
        let fs = Btrfs::open(&mut dev).unwrap();
        assert_eq!(fs.volume_name(), "codecs");
        assert_eq!(fs.checksum(), Checksum::Crc32c);
        assert_eq!(fs.node_size(), 16384);
        for codec in ["zlib", "lzo", "zstd"] {
            let file = |name: &str| format!("/{codec}/{name}");
            assert_eq!(read(&fs, &mut dev, &file("inline.txt")), text(10, 1000));
            assert_eq!(read(&fs, &mut dev, &file("big.txt")), text(11, 300000));
            assert_eq!(read(&fs, &mut dev, &file("mixed.txt")), mixed(12, 200000));
            assert_eq!(read(&fs, &mut dev, &file("noise.bin")), noise(13, 20000));
            // The middle of the first 128 KiB extent was rewritten, so
            // its head and tail are partial references to it.
            let want = patched(text(14, 262144), 40960, &text(15, 8192));
            assert_eq!(read(&fs, &mut dev, &file("partial.txt")), want);
            // Seeks into, across and past compressed extents.
            let mut reader = fs.open_file_reader(&mut dev, &file("partial.txt")).unwrap();
            for (at, len) in [(131000, 500), (40000, 10000), (262100, 44), (5, 1)] {
                let mut got = vec![0; len];
                reader.seek(SeekFrom::Start(at as u64)).unwrap();
                reader.read_exact(&mut got).unwrap();
                assert_eq!(got, want[at..at + len], "{codec} at {at}");
            }
            reader.seek(SeekFrom::End(10)).unwrap();
            assert_eq!(reader.read(&mut [0; 8]).unwrap(), 0);
        }
    }

    #[test]
    fn plain_prealloc_and_hole_extents() {
        let mut dev = single("codecs");
        let fs = Btrfs::open(&mut dev).unwrap();
        assert_eq!(read(&fs, &mut dev, "/plain/noise.bin"), noise(20, 100000));
        assert_eq!(
            read(&fs, &mut dev, "/plain/partial.txt"),
            patched(text(21, 131072), 28672, &text(22, 4096))
        );
        assert_eq!(
            read(&fs, &mut dev, "/plain/prealloc.bin"),
            patched(vec![0; 1 << 20], 100000, &text(23, 10000))
        );
        let mut sparse = vec![0; 1500000];
        sparse[..8192].copy_from_slice(&text(24, 8192));
        sparse[258 * 4096..260 * 4096].copy_from_slice(&text(25, 8192));
        assert_eq!(read(&fs, &mut dev, "/plain/sparse.bin"), sparse);
        assert!(read(&fs, &mut dev, "/plain/empty").is_empty());
    }

    #[test]
    fn attributes_special_files_links_and_xattrs() {
        let mut dev = single("codecs");
        let mut fs = Btrfs::open(&mut dev).unwrap();
        let long = "n".repeat(255);
        let mut want = vec![
            "attrs.txt",
            "blk",
            "chr",
            "fifo",
            "hardlink",
            "link",
            "longlink",
            "lzo",
            "plain",
            "sock",
            "zlib",
            "zstd",
        ];
        want.push(&long);
        want.sort_unstable();
        assert_eq!(names(&fs, &mut dev, "/"), want);
        assert_eq!(read(&fs, &mut dev, &long), text(26, 100));

        let list = fs.list(&mut dev, Path::new("/")).unwrap();
        let kind = |name: &str| list.iter().find(|e| e.name == name).unwrap().kind;
        assert_eq!(kind("fifo"), EntryKind::Fifo);
        assert_eq!(kind("sock"), EntryKind::Socket);
        assert_eq!(kind("chr"), EntryKind::Char);
        assert_eq!(kind("blk"), EntryKind::Block);
        assert_eq!(kind("link"), EntryKind::Symlink);
        assert_eq!(kind("plain"), EntryKind::Dir);
        let entry = list.iter().find(|e| e.name == "attrs.txt").unwrap();
        assert_eq!(
            (entry.kind, entry.size, entry.inode),
            (EntryKind::Regular, 5000, 288)
        );

        let attrs = fs.getattr(&mut dev, Path::new("/attrs.txt")).unwrap();
        assert_eq!(
            (attrs.mode, attrs.uid, attrs.gid, attrs.size, attrs.nlink),
            (0o4751, 1234, 4321, 5000, 1)
        );
        assert_eq!((attrs.atime, attrs.mtime), (1_500_000_000, 1_600_000_000));
        assert!(attrs.ctime > 1_700_000_000);
        assert_eq!(attrs.inode, 288);
        assert_eq!(attrs.blocks, 16);
        let chr = fs.getattr(&mut dev, Path::new("/chr")).unwrap();
        assert_eq!(chr.rdev, encode_devnum(7, 5));
        let blk = fs.getattr(&mut dev, Path::new("/blk")).unwrap();
        assert_eq!(blk.rdev, encode_devnum(259, 70000));
        let root = fs.getattr(&mut dev, Path::new("/")).unwrap();
        assert_eq!(
            (root.kind, root.inode, root.mode),
            (EntryKind::Dir, 256, 0o755)
        );

        let hard = fs.getattr(&mut dev, Path::new("/hardlink")).unwrap();
        let orig = fs.getattr(&mut dev, Path::new("/plain/noise.bin")).unwrap();
        assert_eq!((hard.nlink, hard.inode), (2, orig.inode));
        assert_eq!(read(&fs, &mut dev, "/hardlink"), noise(20, 100000));

        assert_eq!(
            fs.read_symlink(&mut dev, "/link").unwrap(),
            "plain/noise.bin"
        );
        assert_eq!(
            fs.read_symlink(&mut dev, "/longlink").unwrap(),
            format!("{}/target", "x".repeat(200))
        );
        assert!(fs.read_symlink(&mut dev, "/attrs.txt").is_err());
        assert!(fs.open_file_reader(&mut dev, "/plain").is_err());
        assert!(fs.open_file_reader(&mut dev, "/plain/absent").is_err());
        assert!(fs.list_path(&mut dev, "/attrs.txt").is_err());

        let mut xattrs = fs.list_xattrs(&mut dev, Path::new("/attrs.txt")).unwrap();
        xattrs.sort_by(|a, b| a.name.cmp(&b.name));
        let big: Vec<u8> = text(28, 3000)
            .into_iter()
            .map(|b| if b == b'\n' { b'|' } else { b })
            .collect();
        assert_eq!(xattrs.len(), 2);
        assert_eq!(
            (xattrs[0].name.as_str(), &xattrs[0].value),
            ("user.big", &big)
        );
        assert_eq!(
            (xattrs[1].name.as_str(), xattrs[1].value.as_slice()),
            ("user.one", b"first".as_slice())
        );
        let dir = fs.xattrs(&mut dev, "/plain").unwrap();
        assert_eq!(dir.len(), 1);
        assert_eq!(
            (dir[0].name.as_str(), dir[0].value.as_slice()),
            ("user.dir", b"on-a-directory".as_slice())
        );
        assert!(fs.xattrs(&mut dev, "/link").unwrap().is_empty());

        let stat = fs.statfs(&mut dev).unwrap();
        assert_eq!((stat.block_size, stat.blocks), (4096, 65536));
        assert!(stat.blocks_free > 0 && stat.blocks_free < stat.blocks);
        assert!(matches!(
            fs.remove(&mut dev, Path::new("/fifo")),
            Err(fstool::Error::Immutable { .. })
        ));
    }

    #[test]
    fn xxhash_small_nodes_deep_tree_and_explicit_holes() {
        let mut dev = single("small");
        let fs = Btrfs::open(&mut dev).unwrap();
        assert_eq!(fs.checksum(), Checksum::XxHash64);
        assert_eq!(fs.node_size(), 4096);
        // 2500 entries put the directory index on a three-level tree.
        let list = fs.list_path(&mut dev, "/bigdir").unwrap();
        assert_eq!(list.len(), 2500);
        for (i, entry) in list.iter().enumerate() {
            assert_eq!(entry.name, format!("file-{i}"));
            assert_eq!(entry.size, if i == 1234 { 77 } else { 0 });
        }
        assert_eq!(read(&fs, &mut dev, "/bigdir/file-1234"), text(30, 77));
        assert!(read(&fs, &mut dev, "/bigdir/file-2499").is_empty());
        // 150 separate extents alternating with explicit hole extents.
        let mut want = text(31, 1228800);
        for block in want.chunks_mut(4096).skip(1).step_by(2) {
            block.fill(0);
        }
        assert_eq!(read(&fs, &mut dev, "/frag.bin"), want);
        let mut sparse = vec![0; 102 * 4096];
        sparse[..8192].copy_from_slice(&text(32, 8192));
        sparse[100 * 4096..].copy_from_slice(&text(33, 8192));
        assert_eq!(read(&fs, &mut dev, "/sparse.bin"), sparse);
    }

    #[test]
    fn sha256_mixed_block_groups_from_rootdir() {
        let mut dev = single("mixed");
        let fs = Btrfs::open(&mut dev).unwrap();
        assert_eq!(fs.checksum(), Checksum::Sha256);
        assert_eq!(fs.volume_name(), "mixed");
        check_populated(&fs, &mut dev);
    }

    #[test]
    fn blake2b_large_nodes_block_group_tree_and_mkfs_compression() {
        let mut dev = single("blake");
        let fs = Btrfs::open(&mut dev).unwrap();
        assert_eq!(fs.checksum(), Checksum::Blake2b);
        assert_eq!(fs.node_size(), 65536);
        check_populated(&fs, &mut dev);
    }

    #[test]
    fn corrupt_tree_block_fails_its_checksum() {
        for (name, at) in [("small", 40), ("mixed", 150), ("blake", 4000)] {
            let mut dev = single(name);
            // Find the tree blocks: they carry the fsid at offset 32.
            let fsid = dev.blocks[&65536][32..48].to_vec();
            let hits: Vec<u64> = dev
                .blocks
                .iter()
                .filter(|(off, block)| **off > 65536 && block[32..48] == fsid)
                .map(|(off, _)| *off)
                .collect();
            assert!(!hits.is_empty());
            for off in hits {
                dev.blocks.get_mut(&off).unwrap()[at] ^= 0x01;
            }
            let failed = match Btrfs::open(&mut dev) {
                Err(e) => e.to_string(),
                Ok(fs) => fs.list_path(&mut dev, "/").unwrap_err().to_string(),
            };
            assert!(failed.contains("checksum"), "{name}: {failed}");
        }
    }

    #[test]
    fn subvolumes_snapshots_and_default_subvolume() {
        let mut dev = single("subvol");
        let mut fs = Btrfs::open(&mut dev).unwrap();
        // `btrfs subvolume set-default` made sv1 (id 256) the default.
        assert_eq!((fs.subvolume_id(), fs.default_subvolume_id()), (256, 256));
        assert_eq!(names(&fs, &mut dev, "/"), ["a.txt", "d", "new.txt"]);
        assert_eq!(read(&fs, &mut dev, "/a.txt"), text(44, 60000));
        assert_eq!(read(&fs, &mut dev, "/new.txt"), text(45, 200));
        assert_eq!(read(&fs, &mut dev, "/d/b.txt"), text(42, 300));
        // A nested subvolume is a directory where it is linked.
        assert_eq!(names(&fs, &mut dev, "/d"), ["b.txt", "nested"]);
        assert_eq!(read(&fs, &mut dev, "/d/nested/n.txt"), text(43, 400));
        let nested = fs.getattr(&mut dev, Path::new("/d/nested")).unwrap();
        assert_eq!((nested.kind, nested.inode), (EntryKind::Dir, 256));

        let list = fs.subvolumes(&mut dev).unwrap();
        let summary: Vec<_> = list
            .iter()
            .map(|s| {
                (
                    s.id,
                    s.parent_id,
                    s.path.as_str(),
                    s.is_snapshot(),
                    s.read_only,
                    s.is_default,
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                (5, 0, "", false, false, false),
                (256, 5, "sv1", false, false, true),
                (257, 256, "sv1/d/nested", false, false, false),
                (258, 5, "snaps/sv1-ro", true, true, false),
                (259, 5, "snaps/deep/sv1-rw", true, false, false),
                (260, 5, "other", false, false, false),
            ]
        );
        assert_eq!(list[3].parent_uuid, Some(list[1].uuid));
        assert_eq!(list[4].parent_uuid, Some(list[1].uuid));
        assert_ne!(list[3].uuid, list[4].uuid);

        fs.set_subvolume(&mut dev, &SubvolumeSelector::TopLevel)
            .unwrap();
        assert_eq!(fs.subvolume_id(), TOP_LEVEL);
        assert_eq!(
            names(&fs, &mut dev, "/"),
            ["other", "snaps", "sv1", "top.txt"]
        );
        assert_eq!(read(&fs, &mut dev, "/top.txt"), text(40, 500));
        assert_eq!(read(&fs, &mut dev, "/other/o.txt"), text(47, 100));
        assert_eq!(read(&fs, &mut dev, "/sv1/a.txt"), text(44, 60000));
        // The snapshots kept what sv1 held when they were taken.
        for snap in ["/snaps/sv1-ro", "/snaps/deep/sv1-rw"] {
            assert_eq!(
                read(&fs, &mut dev, &format!("{snap}/a.txt")),
                text(41, 70000)
            );
            assert_eq!(
                read(&fs, &mut dev, &format!("{snap}/d/b.txt")),
                text(42, 300)
            );
            // Snapshots do not recurse: the nested subvolume is an
            // empty directory, as the kernel shows it.
            assert_eq!(
                names(&fs, &mut dev, &format!("{snap}/d")),
                ["b.txt", "nested"]
            );
            assert!(names(&fs, &mut dev, &format!("{snap}/d/nested")).is_empty());
            assert!(
                fs.open_file_reader(&mut dev, &format!("{snap}/d/nested/n.txt"))
                    .is_err()
            );
        }
        assert_eq!(names(&fs, &mut dev, "/snaps/sv1-ro"), ["a.txt", "d"]);
        assert_eq!(
            names(&fs, &mut dev, "/snaps/deep/sv1-rw"),
            ["a.txt", "d", "only-in-rw.txt"]
        );

        fs.set_subvolume(&mut dev, &SubvolumeSelector::Id(258))
            .unwrap();
        assert_eq!(names(&fs, &mut dev, "/"), ["a.txt", "d"]);
        let by_path = SubvolumeSelector::Path("/snaps/deep/sv1-rw".into());
        fs.set_subvolume(&mut dev, &by_path).unwrap();
        assert_eq!(fs.subvolume_id(), 259);
        assert_eq!(read(&fs, &mut dev, "/only-in-rw.txt"), text(46, 100));
        for bad in [
            SubvolumeSelector::Id(999),
            SubvolumeSelector::Id(7),
            SubvolumeSelector::Path("snaps/deep".into()),
            SubvolumeSelector::Path("nowhere".into()),
        ] {
            assert!(fs.set_subvolume(&mut dev, &bad).is_err());
        }
        // A failed selection leaves the current subvolume in place.
        assert_eq!(fs.subvolume_id(), 259);

        let options = Options {
            subvolume: SubvolumeSelector::Path("sv1/d/nested".into()),
            ..Options::default()
        };
        let fs = Btrfs::open_with(&mut dev, options).unwrap();
        assert_eq!(fs.subvolume_id(), 257);
        assert_eq!(names(&fs, &mut dev, "/"), ["n.txt"]);
    }

    #[test]
    fn tree_log_replays_fsynced_file() {
        let mut dev = single("log");
        let log_root = u64::from_le_bytes(dev.blocks[&65536][96..104].try_into().unwrap());
        assert_ne!(log_root, 0);
        let fs = Btrfs::open(&mut dev).unwrap();
        assert_eq!(names(&fs, &mut dev, "/"), ["committed.txt", "fsynced.txt"]);
        assert_eq!(read(&fs, &mut dev, "/committed.txt"), text(50, 5000));
        assert_eq!(read(&fs, &mut dev, "/fsynced.txt"), b"only in the log\n");
    }

    #[test]
    fn corrupted_committed_file_data_fails_checksum_verification() {
        let mut dev = single("codecs");
        let expected = noise(20, 100000);
        let needle = &expected[..64];
        let corrupted = dev.blocks.values_mut().any(|block| {
            if let Some(at) = block
                .windows(needle.len())
                .position(|bytes| bytes == needle)
            {
                block[at] ^= 0x80;
                true
            } else {
                false
            }
        });
        assert!(corrupted, "fixture data not found in physical blocks");
        let fs = Btrfs::open(&mut dev).unwrap();
        let mut reader = fs.open_file_reader(&mut dev, "/plain/noise.bin").unwrap();
        let mut out = Vec::new();
        assert!(reader.read_to_end(&mut out).is_err());
    }

    #[test]
    fn corrupted_log_root_fails_closed() {
        let mut dev = single("log");
        dev.blocks.get_mut(&65536).unwrap()[96] ^= 0x40;
        assert!(Btrfs::open(&mut dev).is_err());
    }
    fn open_set(
        devs: &[Sparse],
        primary: usize,
        others: &[usize],
    ) -> (Sparse, fstool::Result<Btrfs>) {
        let mut dev = devs[primary].clone();
        let options = Options {
            devices: others
                .iter()
                .map(|&i| Box::new(devs[i].clone()) as Box<dyn BlockDevice>)
                .collect(),
            ..Options::default()
        };
        let fs = Btrfs::open_with(&mut dev, options);
        (dev, fs)
    }

    /// Every way to keep `keep` of `n` devices, each with every kept
    /// device as the primary and the rest in reverse order.
    fn subsets(n: usize, keep: usize) -> Vec<(usize, Vec<usize>)> {
        let mut out = Vec::new();
        for mask in 0u32..1 << n {
            if mask.count_ones() as usize != keep {
                continue;
            }
            let kept: Vec<usize> = (0..n).filter(|i| mask >> i & 1 != 0).collect();
            for &primary in &kept {
                let others = kept
                    .iter()
                    .rev()
                    .copied()
                    .filter(|&i| i != primary)
                    .collect();
                out.push((primary, others));
            }
        }
        out
    }

    /// Check that the volume reads correctly with any `tolerated`
    /// members absent, and fails cleanly with one more gone.
    fn check_profile(name: &str, members: usize, tolerated: usize, fatal: bool) {
        let devs = pack(name);
        assert_eq!(devs.len(), members);
        for missing in 0..=tolerated {
            for (primary, others) in subsets(members, members - missing) {
                let (mut dev, fs) = open_set(&devs, primary, &others);
                let fs = fs.unwrap_or_else(|e| panic!("{name} {primary} {others:?}: {e}"));
                assert_eq!(fs.volume_name(), name);
                assert_eq!(fs.num_devices(), members as u64);
                assert_eq!(fs.missing_devices().len(), missing);
                check_populated(&fs, &mut dev);
            }
        }
        if fatal && tolerated + 1 < members {
            for (primary, others) in subsets(members, members - tolerated - 1) {
                let (mut dev, fs) = open_set(&devs, primary, &others);
                let complete = fs.and_then(|fs| {
                    let mut out = Vec::new();
                    fs.open_file_reader(&mut dev, "/big.txt")?
                        .read_to_end(&mut out)?;
                    Ok(out)
                });
                assert!(complete.is_err(), "{name} {primary} {others:?}");
            }
        }
    }

    #[test]
    fn dup_single_device() {
        check_profile("dup", 1, 0, true);
    }
    #[test]
    fn raid0_three_devices() {
        check_profile("raid0", 3, 0, true);
    }
    #[test]
    fn raid1_reads_from_either_mirror() {
        check_profile("raid1", 2, 1, true);
    }
    #[test]
    fn raid1c3_reads_from_any_one_mirror() {
        check_profile("raid1c3", 3, 2, true);
    }
    #[test]
    fn raid1c4_reads_from_any_one_mirror() {
        check_profile("raid1c4", 4, 3, true);
    }
    #[test]
    fn raid5_rebuilds_one_missing_member() {
        check_profile("raid5", 3, 1, true);
    }
    #[test]
    fn raid6_rebuilds_two_missing_members() {
        check_profile("raid6", 4, 2, true);
    }

    #[test]
    fn raid10_reads_with_one_member_of_each_pair() {
        let devs = pack("raid10");
        check_profile("raid10", 4, 1, false);
        // Two missing members are survivable when they are not mirrors
        // of each other; some pairing of the four devices must work and
        // none may panic.
        let mut readable = 0;
        for (primary, others) in subsets(4, 2) {
            let (mut dev, fs) = open_set(&devs, primary, &others);
            if let Ok(fs) = fs
                && let Ok(mut reader) = fs.open_file_reader(&mut dev, "/big.txt")
            {
                let mut out = Vec::new();
                if reader.read_to_end(&mut out).is_ok() {
                    assert_eq!(out, text(1, 448000));
                    readable += 1;
                }
            }
        }
        assert!(readable >= 8, "{readable}");
    }

    #[test]
    fn corrupt_mirror_falls_back_to_the_good_copy() {
        let devs = pack("raid1");
        let mut bad = devs.clone();
        // Damage every tree block on the first device.
        let fsid = bad[0].blocks[&65536][32..48].to_vec();
        for (off, block) in bad[0].blocks.iter_mut() {
            if *off > 65536 && block[32..48] == fsid {
                block[200] ^= 0xff;
            }
        }
        for primary in 0..2 {
            let (mut dev, fs) = open_set(&bad, primary, &[1 - primary]);
            check_populated(&fs.unwrap(), &mut dev);
        }
    }

    #[test]
    fn foreign_and_duplicate_members_are_rejected() {
        let raid1 = pack("raid1");
        let other = single("subvol");
        let mut dev = raid1[0].clone();
        for member in [other, raid1[0].clone()] {
            let options = Options {
                devices: vec![Box::new(member)],
                ..Options::default()
            };
            assert!(matches!(
                Btrfs::open_with(&mut dev, options),
                Err(fstool::Error::InvalidArgument(_))
            ));
        }
    }

    /// Walk the whole volume through the public API, ignoring errors.
    /// Returns the number of bytes read.
    fn crawl(fs: &mut Btrfs, dev: &mut dyn BlockDevice) -> u64 {
        let mut total = 0;
        let mut pending = vec![(String::from("/"), 0)];
        let mut visited = 0;
        let _ = fs.statfs(dev);
        let _ = fs.subvolumes(dev);
        while let Some((path, depth)) = pending.pop() {
            visited += 1;
            if visited > 5000 || depth > 12 {
                continue;
            }
            let _ = fs.xattrs(dev, &path);
            let Ok(list) = fs.list_path(dev, &path) else {
                continue;
            };
            for entry in list.into_iter().take(200) {
                let child = format!("{}/{}", path.trim_end_matches('/'), entry.name);
                match entry.kind {
                    EntryKind::Dir => pending.push((child, depth + 1)),
                    EntryKind::Symlink => {
                        let _ = Btrfs::read_symlink(fs, dev, &child);
                    }
                    EntryKind::Regular => {
                        let _ = fs.xattrs(dev, &child);
                        if let Ok(mut reader) = fs.open_file_reader(dev, &child) {
                            let mut buf = vec![0; 1 << 16];
                            // Bound the work whatever size the inode claims.
                            for _ in 0..64 {
                                match reader.read(&mut buf) {
                                    Ok(n) if n > 0 => total += n as u64,
                                    _ => break,
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        total
    }

    fn crawl_set(devs: &[Sparse]) -> u64 {
        let others: Vec<usize> = (1..devs.len()).collect();
        let (mut dev, fs) = open_set(devs, 0, &others);
        let Ok(mut fs) = fs else {
            return 0;
        };
        let _ = fs.set_subvolume(&mut dev, &SubvolumeSelector::TopLevel);
        crawl(&mut fs, &mut dev)
    }

    #[test]
    fn truncated_images_never_panic() {
        for name in ["codecs", "subvol", "small", "raid5", "blake"] {
            let devs = pack(name);
            assert!(crawl_set(&devs) > 0, "{name}");
            // Cut at and around every stored block boundary: that is
            // where the superblock, the trees and the data live.
            let offsets: Vec<u64> = devs[0].blocks.keys().copied().collect();
            let step = offsets.len().div_ceil(40);
            for &off in offsets.iter().step_by(step) {
                for size in [off, off + 1, off + 2047, off + 4096] {
                    let mut cut = devs.clone();
                    cut[0].size = size;
                    cut[0].blocks.retain(|&at, _| at < size);
                    crawl_set(&cut);
                }
            }
            for size in [0, 1, 65535, 65536, 65536 + 4095] {
                let mut cut = devs.clone();
                cut[0].size = size;
                cut[0].blocks.clear();
                assert!(matches!(btrfs::probe(&mut cut[0]), Ok(false)));
                assert_eq!(crawl_set(&cut), 0);
            }
        }
    }

    #[test]
    fn flipped_metadata_bytes_never_panic() {
        // CRC32C volumes, so that a damaged tree block can be given a
        // valid checksum again and reach the parsers behind it.
        for (name, node) in [("subvol", 16384), ("codecs", 16384), ("raid6", 16384)] {
            let devs = pack(name);
            let fsid = devs[0].blocks[&65536][32..48].to_vec();
            // Stored blocks that start a tree block, plus the superblock.
            let heads: Vec<u64> = devs[0]
                .blocks
                .iter()
                .filter(|(_, block)| block[32..48] == fsid)
                .map(|(off, _)| *off)
                .collect();
            assert!(heads.len() > 4);
            let mut random = noise(name.len() as u64, 8 * 4000).into_iter();
            let mut next = |bound: usize| {
                let bytes: Vec<u8> = random.by_ref().take(4).collect();
                u32::from_le_bytes(bytes.try_into().unwrap()) as usize % bound
            };
            let rounds = if name == "subvol" { 300 } else { 60 };
            for round in 0..rounds {
                let mut bad = devs.clone();
                let head = heads[next(heads.len())];
                let size = if head == 65536 { 4096 } else { node };
                // Favour the header and the item table.
                let at = if round % 3 == 0 {
                    next(size)
                } else {
                    next(600.min(size))
                };
                let bit = 1u8 << next(8);
                let value = next(256) as u8;
                let mut block = Vec::new();
                for part in 0..size / BLOCK {
                    let off = head + (part * BLOCK) as u64;
                    match bad[0].blocks.get(&off) {
                        Some(b) => block.extend_from_slice(b),
                        None => block.extend_from_slice(&[0; BLOCK]),
                    }
                }
                if round % 2 == 0 {
                    block[at] ^= bit;
                } else {
                    block[at] = value;
                }
                if round % 5 != 4 {
                    let crc = fstool::crc::crc32c(&block[32..]);
                    block[..4].copy_from_slice(&crc.to_le_bytes());
                }
                for (part, bytes) in block.chunks(BLOCK).enumerate() {
                    bad[0]
                        .blocks
                        .insert(head + (part * BLOCK) as u64, bytes.to_vec());
                }
                crawl_set(&bad);
                // The same damage with a member short, so that parity
                // and mirror fallbacks see it too.
                if bad.len() > 1 {
                    bad.pop();
                    crawl_set(&bad);
                }
            }
        }
    }
}

#[cfg(unix)]
mod external {
    use super::*;
    use fstool::block::{BlockDevice, FileBackend};
    use fstool::fs::Filesystem;
    use fstool::inspect::AnyFs;
    use std::fs;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::Path;
    use std::process::Command;

    fn fixture(profile: &str, large: bool) -> Option<(tempfile::TempDir, Vec<u8>)> {
        if Command::new("mkfs.btrfs")
            .arg("--version")
            .output()
            .is_err()
        {
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("root");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/hello"), b"from btrfs").unwrap();
        std::os::unix::fs::symlink("sub/hello", src.join("link")).unwrap();
        let body: Vec<_> = (0..160017).map(|x| (x % 251) as u8).collect();
        fs::write(src.join("bytes"), &body).unwrap();
        fs::hard_link(src.join("bytes"), src.join("alias")).unwrap();
        let mut hole = fs::File::create(src.join("sparse")).unwrap();
        hole.seek(SeekFrom::Start(65537)).unwrap();
        hole.write_all(b"tail").unwrap();
        if large {
            for i in 0..225 {
                fs::write(src.join("sub").join(format!("file-{i}")), i.to_string()).unwrap();
            }
        }
        let image = tmp.path().join("disk");
        fs::File::create(&image)
            .unwrap()
            .set_len(128 << 20)
            .unwrap();
        let out = Command::new("mkfs.btrfs")
            .args([
                "-q",
                "-L",
                "reader",
                "-m",
                profile,
                "-n",
                "4096",
                "-s",
                "4096",
                "--rootdir",
            ])
            .arg(&src)
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Some((tmp, body))
    }

    #[test]
    fn duplicated_metadata_multi_level_tree_and_uncompressed_data() {
        let Some((temp, body)) = fixture("dup", true) else {
            return;
        };
        let mut dev = FileBackend::open_read_only(temp.path().join("disk")).unwrap();
        let mut any = AnyFs::open(&mut dev).unwrap();
        assert_eq!(any.kind(), FsKind::Btrfs);
        assert_eq!(any.kind_string(), "btrfs");
        assert!(!any.supports_mutation());
        assert_eq!(any.list(&mut dev, "/sub").unwrap().len(), 226);
        assert_eq!(any.read_symlink(&mut dev, "link").unwrap(), "sub/hello");
        let mut data = Vec::new();
        any.copy_file_to(&mut dev, "/sub/hello", &mut data).unwrap();
        assert_eq!(data, b"from btrfs");
        data.clear();
        any.copy_file_to(&mut dev, "/sub/file-224", &mut data)
            .unwrap();
        assert_eq!(data, b"224");
        data.clear();
        any.copy_file_to(&mut dev, "/sparse", &mut data).unwrap();
        assert_eq!(&data[65537..], b"tail");
        assert!(data[..65537].iter().all(|&b| b == 0));
        let mut fs = inspect::open(&mut dev).unwrap();
        let attrs = fs.getattr(&mut dev, Path::new("/alias")).unwrap();
        assert_eq!(attrs.nlink, 2);
        assert_eq!(
            attrs.inode,
            fs.getattr(&mut dev, Path::new("/bytes")).unwrap().inode
        );
        let mut h = fs.open_file_ro(&mut dev, Path::new("/alias")).unwrap();
        assert_eq!(h.len(), body.len() as u64);
        h.seek(SeekFrom::Start(65533)).unwrap();
        data.clear();
        h.read_to_end(&mut data).unwrap();
        assert_eq!(data, body[65533..]);
    }

    #[test]
    fn single_metadata_tree_checksum_and_immutable_surface() {
        let Some((temp, _)) = fixture("single", false) else {
            return;
        };
        let path = temp.path().join("disk");
        let mut dev = FileBackend::open(&path).unwrap();
        let mut fs = Btrfs::open(&mut dev).unwrap();
        assert_eq!(fs.volume_name(), "reader");
        assert_eq!(fs.node_size(), 4096);
        assert_eq!(fs.sector_size(), 4096);
        assert!(matches!(
            fs.remove(&mut dev, Path::new("/bytes")),
            Err(fstool::Error::Immutable { .. })
        ));

        // Resolve the chunk root through the first system chunk stripe.
        let mut sb = [0; 4096];
        dev.read_at(SUPER as u64, &mut sb).unwrap();
        let u64_at = |i: usize| u64::from_le_bytes(sb[i..i + 8].try_into().unwrap());
        let logical = u64_at(88);
        let physical = u64_at(811 + 17 + 56) + (logical - u64_at(811 + 9));
        dev.write_at(physical + 32, &[0; 16]).unwrap();
        let err = Btrfs::open(&mut dev).err().unwrap();
        assert!(err.to_string().contains("checksum"));
    }
}
