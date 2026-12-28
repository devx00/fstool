//! Linux romfs reader tests against images written by `genromfs`.
//!
//! Fixtures were produced with genromfs 0.5.2 (Debian package
//! `genromfs 0.5.2-4`) in `docker run --rm debian:bookworm-slim`, as root:
//!
//! ```sh
//! mkdir -p tree && cd tree
//! mkdir -p bin etc/init.d dev usr/share/doc/deep/deeper/deepest empty
//! printf 'hello romfs\n' > etc/hello.txt
//! : > etc/empty
//! printf 15 > etc/n15_56789012345
//! printf 16 > etc/n16_567890123456
//! printf 17 > etc/n17_5678901234567
//! printf 31 > etc/n31_567890123456789012345678901
//! printf 32 > etc/n32_5678901234567890123456789012
//! printf '#!/bin/sh\necho hi\n' > bin/run.sh; chmod 755 bin/run.sh
//! ln bin/run.sh bin/run-hard
//! ln bin/run.sh etc/init.d/S01run
//! ln -s ../bin/run.sh etc/run-link
//! ln -s /absolute/target usr/abs-link
//! LONG=$(head -c 200 /dev/zero | tr '\0' 'L')
//! printf 'long name\n' > usr/share/$LONG
//! printf 'deep file\n' > usr/share/doc/deep/deeper/deepest/leaf.txt
//! awk 'BEGIN{for(i=0;i<25000;i++) printf "%07d\n", i}' > usr/big.bin
//! mknod dev/console c 5 1
//! mkfifo dev/fifo
//! # genromfs turns empty files named "@name,type,major,minor" into nodes
//! # (the container may not open real block devices).
//! : > "dev/@sda,b,8,0"
//! : > "dev/@big,c,300,513"
//! perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Local=>"dev/sock",Listen=>1) or die'
//! : > "dev/@pipe,p,0,0"
//! : > "dev/@ttyS1,c,4,65"
//! cd ..
//! genromfs -f romfs_basic.img -d tree -V fstoolvol
//!
//! mkdir small; printf 'x' > small/a; mkdir small/d; printf 'yy' > small/d/b
//! genromfs -f romfs_longvol.img -d small -V "a-volume-name-of-32-characters!!"
//! genromfs -f romfs_align.img -d small -V v -a 64 -A 256,a
//! ```

#![cfg(feature = "romfs")]

use fstool::block::MemoryBackend;
use fstool::fs::romfs::{self, Romfs};
use fstool::fs::{EntryKind, Filesystem};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const BASIC: &[u8] = include_bytes!("romfs_basic.img");
const LONGVOL: &[u8] = include_bytes!("romfs_longvol.img");
const ALIGN: &[u8] = include_bytes!("romfs_align.img");

fn open(bytes: &[u8]) -> (Romfs, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
    assert!(romfs::probe(&mut dev).unwrap());
    (Romfs::open(&mut dev).unwrap(), dev)
}

fn names(fs: &Romfs, dev: &mut MemoryBackend, path: &str) -> Vec<String> {
    let mut names: Vec<_> = fs
        .list_path(dev, path)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    names
}

fn contents(fs: &Romfs, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn big() -> Vec<u8> {
    (0..25000)
        .flat_map(|i| format!("{i:07}\n").into_bytes())
        .collect()
}

/// Recompute the superblock checksum after patching the first 512 bytes.
fn fix_checksum(img: &mut [u8]) {
    let size = u32::from_be_bytes(img[8..12].try_into().unwrap()) as usize;
    let span = size.min(512).min(img.len()) & !3;
    img[12..16].fill(0);
    let sum = img[..span].chunks_exact(4).fold(0u32, |s, w| {
        s.wrapping_add(u32::from_be_bytes(w.try_into().unwrap()))
    });
    img[12..16].copy_from_slice(&sum.wrapping_neg().to_be_bytes());
}

#[test]
fn superblock_and_statfs() {
    let (mut fs, mut dev) = open(BASIC);
    assert_eq!(fs.volume_name(), "fstoolvol");
    let size = u64::from(u32::from_be_bytes(BASIC[8..12].try_into().unwrap()));
    assert_eq!(fs.image_size(), size);
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(st.block_size, 1024);
    assert_eq!(st.blocks, size.div_ceil(1024));
    assert_eq!(st.blocks_free, 0);

    // A volume name that exactly fills two 16-byte blocks takes a third
    // for its terminator.
    let (fs, mut dev) = open(LONGVOL);
    assert_eq!(fs.volume_name(), "a-volume-name-of-32-characters!!");
    assert_eq!(names(&fs, &mut dev, "/"), ["a", "d"]);
    assert_eq!(contents(&fs, &mut dev, "d/b"), b"yy");
}

#[test]
fn listings() {
    let (fs, mut dev) = open(BASIC);
    assert_eq!(
        names(&fs, &mut dev, "/"),
        ["bin", "dev", "empty", "etc", "usr"]
    );
    assert_eq!(names(&fs, &mut dev, ""), names(&fs, &mut dev, "/"));
    assert_eq!(names(&fs, &mut dev, "bin"), ["run-hard", "run.sh"]);
    assert_eq!(names(&fs, &mut dev, "/empty"), [] as [&str; 0]);
    assert_eq!(
        names(&fs, &mut dev, "/etc"),
        [
            "empty",
            "hello.txt",
            "init.d",
            "n15_56789012345",
            "n16_567890123456",
            "n17_5678901234567",
            "n31_567890123456789012345678901",
            "n32_5678901234567890123456789012",
            "run-link",
        ]
    );
    assert_eq!(
        names(&fs, &mut dev, "/dev"),
        ["big", "console", "fifo", "pipe", "sda", "sock", "ttyS1"]
    );
    let long = "L".repeat(200);
    assert_eq!(names(&fs, &mut dev, "usr/share"), [long.as_str(), "doc"]);

    let etc = fs.list_path(&mut dev, "etc").unwrap();
    let kind = |n: &str| etc.iter().find(|e| e.name == n).unwrap();
    assert_eq!(kind("init.d").kind, EntryKind::Dir);
    assert_eq!(kind("run-link").kind, EntryKind::Symlink);
    assert_eq!(kind("hello.txt").kind, EntryKind::Regular);
    assert_eq!(kind("hello.txt").size, 12);
    // A hard-link entry reports the file it resolves to.
    let hard = &fs.list_path(&mut dev, "bin").unwrap();
    assert!(
        hard.iter()
            .all(|e| e.kind == EntryKind::Regular && e.size == 18)
    );
    assert_eq!(hard[0].inode, hard[1].inode);

    assert!(fs.list_path(&mut dev, "etc/hello.txt").is_err());
    assert!(fs.list_path(&mut dev, "nope").is_err());
}

#[test]
fn file_contents() {
    let (fs, mut dev) = open(BASIC);
    assert_eq!(contents(&fs, &mut dev, "/etc/hello.txt"), b"hello romfs\n");
    assert_eq!(contents(&fs, &mut dev, "/etc/empty"), b"");
    // Names around the 16-byte padding boundaries place the body correctly.
    for (name, body) in [
        ("n15_56789012345", "15"),
        ("n16_567890123456", "16"),
        ("n17_5678901234567", "17"),
        ("n31_567890123456789012345678901", "31"),
        ("n32_5678901234567890123456789012", "32"),
    ] {
        assert_eq!(
            contents(&fs, &mut dev, &format!("etc/{name}")),
            body.as_bytes()
        );
    }
    let long = format!("usr/share/{}", "L".repeat(200));
    assert_eq!(contents(&fs, &mut dev, &long), b"long name\n");
    assert_eq!(
        contents(&fs, &mut dev, "usr/share/doc/deep/deeper/deepest/leaf.txt"),
        b"deep file\n"
    );
    assert!(fs.open_file_reader(&mut dev, "etc").is_err());
    assert!(fs.open_file_reader(&mut dev, "etc/run-link").is_err());
}

#[test]
fn large_file_and_seeking() {
    let (mut fs, mut dev) = open(BASIC);
    let want = big();
    assert_eq!(want.len(), 200_000);
    assert_eq!(contents(&fs, &mut dev, "usr/big.bin"), want);

    let mut r = fs
        .open_file_ro(&mut dev, Path::new("/usr/big.bin"))
        .unwrap();
    assert_eq!(r.len(), 200_000);
    let mut buf = [0; 16];
    r.seek(SeekFrom::Start(123_456)).unwrap();
    r.read_exact(&mut buf).unwrap();
    assert_eq!(buf, want[123_456..123_472]);
    r.seek(SeekFrom::End(-8)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"0024999\n");
    r.seek(SeekFrom::Current(1000)).unwrap();
    assert_eq!(r.read(&mut buf).unwrap(), 0);
    assert!(r.seek(SeekFrom::End(-200_001)).is_err());
}

#[test]
fn hard_links_resolve_to_one_inode() {
    let (mut fs, mut dev) = open(BASIC);
    let body = b"#!/bin/sh\necho hi\n";
    let mut inodes = Vec::new();
    for path in ["bin/run.sh", "bin/run-hard", "etc/init.d/S01run"] {
        assert_eq!(contents(&fs, &mut dev, path), body);
        let a = fs.getattr(&mut dev, Path::new(path)).unwrap();
        assert_eq!(a.kind, EntryKind::Regular);
        assert_eq!(a.mode, 0o755);
        assert_eq!(a.size, 18);
        inodes.push(a.inode);
    }
    assert!(inodes[0] != 0 && inodes.iter().all(|&i| i == inodes[0]));

    // The stored `.` and `..` hard links resolve like any other entry.
    let ino = |fs: &mut Romfs, dev: &mut MemoryBackend, p: &str| {
        let a = fs.getattr(dev, Path::new(p)).unwrap();
        assert_eq!(a.kind, EntryKind::Dir);
        a.inode
    };
    let root = ino(&mut fs, &mut dev, "/");
    let etc = ino(&mut fs, &mut dev, "/etc");
    let initd = ino(&mut fs, &mut dev, "/etc/init.d");
    assert!(root != etc && etc != initd);
    assert_eq!(ino(&mut fs, &mut dev, "/.."), root);
    assert_eq!(ino(&mut fs, &mut dev, "/etc/.."), root);
    assert_eq!(ino(&mut fs, &mut dev, "/etc/init.d/./.."), etc);
    assert_eq!(ino(&mut fs, &mut dev, "/etc/init.d/../init.d"), initd);
    assert_eq!(
        contents(&fs, &mut dev, "usr/share/doc/../../../etc/hello.txt"),
        b"hello romfs\n"
    );
    assert_eq!(
        fs.list_path(&mut dev, "/")
            .unwrap()
            .iter()
            .find(|e| e.name == "etc")
            .unwrap()
            .inode,
        etc
    );
}

#[test]
fn attributes() {
    let (mut fs, mut dev) = open(BASIC);
    let mut attr = |p: &str| fs.getattr(&mut dev, Path::new(p)).unwrap();

    let f = attr("etc/hello.txt");
    assert_eq!(
        (f.kind, f.mode, f.size, f.nlink),
        (EntryKind::Regular, 0o644, 12, 1)
    );
    assert_eq!((f.uid, f.gid, f.mtime, f.rdev, f.blocks), (0, 0, 0, 0, 1));
    assert_eq!(attr("usr/big.bin").blocks, 391);
    // genromfs marks directories executable.
    let d = attr("usr/share");
    assert_eq!((d.kind, d.mode), (EntryKind::Dir, 0o755));

    let dev_of = |major: u32, minor: u32| (major << 8) | (minor & 0xff) | ((minor & !0xff) << 12);
    for (path, kind, rdev) in [
        ("dev/console", EntryKind::Char, dev_of(5, 1)),
        ("dev/ttyS1", EntryKind::Char, dev_of(4, 65)),
        ("dev/big", EntryKind::Char, dev_of(300, 513)),
        ("dev/sda", EntryKind::Block, dev_of(8, 0)),
    ] {
        let a = attr(path);
        assert_eq!(
            (a.kind, a.mode, a.rdev, a.size),
            (kind, 0o600, rdev, 0),
            "{path}"
        );
    }
    for (path, kind) in [
        ("dev/fifo", EntryKind::Fifo),
        ("dev/pipe", EntryKind::Fifo),
        ("dev/sock", EntryKind::Socket),
    ] {
        let a = attr(path);
        assert_eq!(
            (a.kind, a.mode, a.rdev, a.size),
            (kind, 0o644, 0, 0),
            "{path}"
        );
    }
}

#[test]
fn symlinks() {
    let (mut fs, mut dev) = open(BASIC);
    assert_eq!(
        fs.read_symlink(&mut dev, "etc/run-link").unwrap(),
        "../bin/run.sh"
    );
    assert_eq!(
        fs.read_symlink(&mut dev, "/usr/abs-link").unwrap(),
        "/absolute/target"
    );
    let a = fs.getattr(&mut dev, Path::new("usr/abs-link")).unwrap();
    assert_eq!((a.kind, a.mode, a.size), (EntryKind::Symlink, 0o777, 16));
    assert!(fs.read_symlink(&mut dev, "etc/hello.txt").is_err());
}

#[test]
fn alignment_and_padding() {
    // `-a 64 -A 256,a`: bodies aligned by filler entries; the file is
    // padded past the size recorded in the superblock.
    let (fs, mut dev) = open(ALIGN);
    assert!(fs.image_size() < ALIGN.len() as u64);
    assert_eq!(contents(&fs, &mut dev, "a"), b"x");
    assert_eq!(contents(&fs, &mut dev, "d/b"), b"yy");

    // Embedded in a larger device with arbitrary trailing data.
    let mut img = BASIC.to_vec();
    img.extend(std::iter::repeat_n(0xa5, 70_000));
    let (fs, mut dev) = open(&img);
    assert_eq!(contents(&fs, &mut dev, "usr/big.bin"), big());

    // Exactly the declared size is enough; one byte less is not.
    let size = u32::from_be_bytes(BASIC[8..12].try_into().unwrap()) as usize;
    let (fs, mut dev) = open(&BASIC[..size]);
    assert_eq!(contents(&fs, &mut dev, "usr/big.bin"), big());
    let mut dev = MemoryBackend::from_bytes(BASIC[..size - 1].to_vec());
    assert!(romfs::probe(&mut dev).unwrap());
    let err = Romfs::open(&mut dev).err().unwrap();
    assert!(err.to_string().contains("larger than its device"), "{err}");
}

#[test]
fn probe_rejects_foreign_data() {
    for bytes in [
        vec![],
        vec![0; 7],
        vec![0; 4096],
        b"-rom2fs-00000000".to_vec(),
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!romfs::probe(&mut dev).unwrap());
        assert!(Romfs::open(&mut dev).is_err());
    }
}

#[test]
fn superblock_checksum_is_verified() {
    let mut img = LONGVOL.to_vec();
    img[0x100] ^= 1;
    let err = Romfs::open(&mut MemoryBackend::from_bytes(img.clone()))
        .err()
        .unwrap();
    assert!(err.to_string().contains("checksum"), "{err}");
    fix_checksum(&mut img);
    Romfs::open(&mut MemoryBackend::from_bytes(img)).unwrap();
    // Bytes past the first 512 are not covered.
    let mut img = BASIC.to_vec();
    img[0x200] ^= 1;
    Romfs::open(&mut MemoryBackend::from_bytes(img)).unwrap();
}

#[test]
fn loops_are_detected() {
    // romfs_longvol.img: `.` at 0x40, `..` at 0x60, `d` at 0x80.
    assert_eq!(&LONGVOL[0x70..0x73], b"..\0");
    assert_eq!(&LONGVOL[0x90..0x92], b"d\0");

    // `d`'s next pointer leads back to `.`: the root chain never ends.
    let mut img = LONGVOL.to_vec();
    img[0x80..0x84].copy_from_slice(&0x49u32.to_be_bytes());
    fix_checksum(&mut img);
    let mut dev = MemoryBackend::from_bytes(img);
    let fs = Romfs::open(&mut dev).unwrap();
    let err = fs.list_path(&mut dev, "/").err().unwrap();
    assert!(err.to_string().contains("loop"), "{err}");
    let err = fs.open_file_reader(&mut dev, "missing").err().unwrap();
    assert!(err.to_string().contains("loop"), "{err}");

    // `..` becomes a hard link to itself.
    let mut img = LONGVOL.to_vec();
    img[0x64..0x68].copy_from_slice(&0x60u32.to_be_bytes());
    fix_checksum(&mut img);
    let mut dev = MemoryBackend::from_bytes(img);
    let fs = Romfs::open(&mut dev).unwrap();
    assert_eq!(names(&fs, &mut dev, "/"), ["a", "d"]);
    let err = fs.list_path(&mut dev, "/..").err().unwrap();
    assert!(err.to_string().contains("hard link loop"), "{err}");
}

/// Exercise every read path; any outcome but a panic or hang is fine.
/// Hard links can make a directory its own descendant, hence the depth cap.
fn walk(fs: &Romfs, dev: &mut MemoryBackend, path: &str, depth: u32, budget: &mut u32) {
    let Ok(entries) = fs.list_path(dev, path) else {
        return;
    };
    for e in entries {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let child = format!("{path}/{}", e.name);
        match e.kind {
            EntryKind::Dir if depth < 6 => walk(fs, dev, &child, depth + 1, budget),
            EntryKind::Regular => {
                if let Ok(mut r) = fs.open_file_reader(dev, &child) {
                    let mut buf = [0; 4096];
                    let _ = r.read(&mut buf);
                    let _ = r.seek(SeekFrom::End(-1));
                    let _ = r.read(&mut buf);
                }
            }
            EntryKind::Symlink => {
                let _ = fs.read_symlink(dev, &child);
            }
            _ => {}
        }
    }
}

fn exercise(img: Vec<u8>) {
    let mut dev = MemoryBackend::from_bytes(img);
    if !matches!(romfs::probe(&mut dev), Ok(true)) {
        return;
    }
    if let Ok(mut fs) = Romfs::open(&mut dev) {
        let _ = fs.statfs(&mut dev);
        let _ = fs.getattr(&mut dev, Path::new("/d/../d/b"));
        walk(&fs, &mut dev, "", 0, &mut 2000);
    }
}

#[test]
fn truncated_images_never_panic() {
    for len in 0..=LONGVOL.len() {
        exercise(LONGVOL[..len].to_vec());
        // Also with the size field shrunk to match, so the walk is reached.
        if len >= 16 {
            let mut img = LONGVOL[..len].to_vec();
            img[8..12].copy_from_slice(&(len as u32).to_be_bytes());
            fix_checksum(&mut img);
            exercise(img);
        }
    }
    for len in (0..BASIC.len()).step_by(997) {
        let mut img = BASIC[..len].to_vec();
        exercise(img.clone());
        if len >= 16 {
            img[8..12].copy_from_slice(&(len as u32).to_be_bytes());
            fix_checksum(&mut img);
            exercise(img);
        }
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    // Every byte of the small images, several values each, with the
    // superblock checksum repaired so the damage is actually parsed.
    for base in [LONGVOL, ALIGN] {
        let size = u32::from_be_bytes(base[8..12].try_into().unwrap()) as usize;
        for pos in 0..size {
            for value in [
                0x00,
                0xff,
                base[pos] ^ 0x01,
                base[pos] ^ 0x10,
                base[pos] ^ 0x80,
            ] {
                let mut img = base.to_vec();
                img[pos] = value;
                exercise(img.clone());
                fix_checksum(&mut img);
                exercise(img);
            }
        }
    }
    // The large image: all metadata sits outside the 200 KiB body of
    // usr/big.bin, so mutate everything but a sample of that.
    let body = BASIC
        .windows(16)
        .position(|w| w == b"0000000\n0000001\n")
        .unwrap();
    let mut state = 0x9e37_79b9_u32;
    let positions = (0..BASIC.len()).filter(|p| *p < body || *p >= body + 200_000 || p % 1009 == 0);
    for pos in positions {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let mut img = BASIC.to_vec();
        img[pos] ^= (state >> 24) as u8 | 1;
        fix_checksum(&mut img);
        exercise(img);
    }
    // Multi-byte damage: overwrite whole header words with hostile values.
    for pos in (0x20..body.min(BASIC.len() - 4)).step_by(4) {
        for word in [0u32, 0xffff_ffff, 0x20, 0x29, 0x0003_1560, 0x8000_0000] {
            let mut img = BASIC.to_vec();
            img[pos..pos + 4].copy_from_slice(&word.to_be_bytes());
            fix_checksum(&mut img);
            exercise(img);
        }
    }
}

#[test]
fn detected_and_read_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = MemoryBackend::from_bytes(BASIC.to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Romfs);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "romfs");
    assert!(!any.supports_mutation());
    let mut out = Vec::new();
    any.copy_file_to(&mut dev, "/etc/hello.txt", &mut out)
        .unwrap();
    assert_eq!(out, b"hello romfs\n");
    assert_eq!(
        any.read_symlink(&mut dev, "/etc/run-link").unwrap(),
        "../bin/run.sh"
    );
}
