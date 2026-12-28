//! JFFS2 reader tests.
//!
//! Reference fixtures come from `tests/jffs2_mkfixtures.sh` (run in
//! `docker run --rm debian:trixie-slim`, nothing mounted, tools writing
//! plain files):
//!
//! - `mkfs.jffs2` / `sumtool` of mtd-utils 2.3.0 (Debian `1:2.3.0-1`):
//!   ```sh
//!   M="mkfs.jffs2 -r $src -D devtable"
//!   $M -l -e 0x10000 -x rtime -x lzo --with-xattr -o jffs2_le_zlib.img
//!   $M -b -e 0x2000 -x zlib -x lzo -n -o jffs2_be_rtime.img
//!   $M -l -e 0x20000 -x zlib -x rtime -X lzo -o jffs2_le_lzo.img
//!   $M -b -e 0x2000 -s 0x400 -m none -p -o jffs2_be_none.img
//!   sumtool -b -n -e 0x2000 -p -i jffs2_be_rtime.img -o jffs2_be_sum.img
//!   ```
//! - `jffs2_le_lzma.img`: `mkfs.jffs2` of mtd-utils 2.3.1 built with OpenWrt's
//!   `tools/mtd-utils/patches/130-lzma_jffs2.patch` (OpenWrt commit
//!   d870511c827d), `-l -e 0x4000 -x zlib -x rtime -X lzma`.
//! - `jffs2_rubin.bin`: RUBINMIPS / DYNRUBIN streams written by the encoder
//!   of Linux 6.8 `fs/jffs2/compr_rubin.c`, compiled as a userspace program
//!   (no tool writes those two compressors into an image any more).
//!
//! The source tree of the images is described by [`check_tree`]. Histories
//! that only a mounted, written-to filesystem produces (overwrite, unlink,
//! truncate, obsoleted nodes, hole nodes, device nodes in the 32-bit
//! encoding, xattr removal) are hand-built here from nodes with correct
//! CRCs; so are the images that carry the rubin vectors.

#![cfg(feature = "jffs2")]

use fstool::Error;
use fstool::block::MemoryBackend;
use fstool::fs::jffs2::{self, Jffs2, Options};
use fstool::fs::{EntryKind, FileAttrs, FileReadHandle, Filesystem};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const BE_RTIME: &[u8] = include_bytes!("jffs2_be_rtime.img");
const BE_NONE: &[u8] = include_bytes!("jffs2_be_none.img");
const BE_SUM: &[u8] = include_bytes!("jffs2_be_sum.img");
const LE_ZLIB: &[u8] = include_bytes!("jffs2_le_zlib.img");
const LE_LZO: &[u8] = include_bytes!("jffs2_le_lzo.img");
const LE_LZMA: &[u8] = include_bytes!("jffs2_le_lzma.img");
const RUBIN: &[u8] = include_bytes!("jffs2_rubin.bin");

const REG: u32 = 0o100644;
const DIR: u32 = 0o040755;
const LNK: u32 = 0o120777;
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;

fn open(bytes: &[u8]) -> (Jffs2, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
    assert!(jffs2::probe(&mut dev).unwrap());
    (Jffs2::open(&mut dev).unwrap(), dev)
}

fn names(fs: &Jffs2, dev: &mut MemoryBackend, path: &str) -> Vec<String> {
    let list = fs.list_path(dev, path).unwrap();
    list.into_iter().map(|e| e.name).collect()
}

fn read(fs: &Jffs2, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut r = fs.open_file_reader(dev, path).unwrap();
    r.read_to_end(&mut out).unwrap();
    out
}

fn stat(fs: &mut Jffs2, dev: &mut MemoryBackend, path: &str) -> FileAttrs {
    fs.getattr(dev, Path::new(path)).unwrap()
}

// ---- the source tree of the mkfs.jffs2 images ----------------------------

fn text() -> Vec<u8> {
    (0..600)
        .flat_map(|i| format!("line {i:06} of the jffs2 fixture\n").into_bytes())
        .collect()
}

fn lcg(x: &mut u32) -> u32 {
    *x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
    (*x >> 16) & 0x7fff
}

fn random() -> Vec<u8> {
    let mut x = 12345;
    (0..9000).map(|_| lcg(&mut x) as u8).collect()
}

fn sparse() -> Vec<u8> {
    let mut b = vec![0; 20000];
    b[..4].copy_from_slice(b"HEAD");
    b[9000..9003].copy_from_slice(b"MID");
    b[19996..].copy_from_slice(b"TAIL");
    b
}

/// Compare an image with the tree `jffs2_mkfixtures.sh` builds. The image
/// with ACLs has the group bits of `text.txt` replaced by the ACL mask.
fn check_tree(bytes: &[u8], big: bool, text_mode: u16) {
    let (mut fs, mut dev) = open(bytes);
    let dev = &mut dev;
    assert_eq!(fs.is_big_endian(), big);

    assert_eq!(
        names(&fs, dev, "/"),
        [
            "dev",
            "dir",
            "empty",
            "empty_dir",
            "fifo",
            "hello.txt",
            "link",
            "rand.bin",
            "sparse.bin",
            "text.txt"
        ]
    );
    let long = "n".repeat(250);
    assert_eq!(names(&fs, dev, "dir"), ["hardlink.txt", &long, "sub"]);
    assert_eq!(names(&fs, dev, "/dir/sub/"), ["deep", "uplink"]);
    assert_eq!(names(&fs, dev, "dir/sub/deep"), ["file.txt"]);
    assert_eq!(names(&fs, dev, "dev"), ["console", "sda", "ttyS0"]);
    assert!(names(&fs, dev, "empty_dir").is_empty());

    assert_eq!(read(&fs, dev, "hello.txt"), b"hello, jffs2\n");
    assert_eq!(read(&fs, dev, "dir/hardlink.txt"), b"hello, jffs2\n");
    assert_eq!(read(&fs, dev, "text.txt"), text());
    assert_eq!(read(&fs, dev, "rand.bin"), random());
    assert_eq!(read(&fs, dev, "sparse.bin"), sparse());
    assert_eq!(read(&fs, dev, "empty"), b"");
    assert_eq!(read(&fs, dev, "dir/sub/deep/file.txt"), b"deep file\n");
    assert_eq!(read(&fs, dev, &format!("dir/{long}")), b"long name\n");

    // Listings carry kind, inode and size.
    let list = fs.list_path(dev, "/").unwrap();
    let entry = |name: &str| list.iter().find(|e| e.name == name).unwrap();
    assert_eq!(entry("text.txt").kind, EntryKind::Regular);
    assert_eq!(entry("text.txt").size, 19800);
    assert_eq!(entry("dir").kind, EntryKind::Dir);
    assert_eq!(entry("link").kind, EntryKind::Symlink);
    assert_eq!(entry("fifo").kind, EntryKind::Fifo);
    assert_eq!(entry("fifo").size, 0);

    let a = stat(&mut fs, dev, "text.txt");
    assert_eq!((a.kind, a.mode), (EntryKind::Regular, text_mode));
    assert_eq!((a.uid, a.gid, a.size, a.nlink), (1000, 100, 19800, 1));
    assert_eq!(
        (a.atime, a.mtime, a.ctime),
        (1_000_000_000, 1_000_000_000, 1_000_000_000)
    );
    assert_eq!(a.blocks, 39);
    assert_eq!(a.inode, entry("text.txt").inode);
    assert_eq!(stat(&mut fs, dev, "rand.bin").mode, 0o4755);

    // Hard links share one inode and count both names.
    let a = stat(&mut fs, dev, "hello.txt");
    let b = stat(&mut fs, dev, "dir/hardlink.txt");
    assert_eq!((a.nlink, b.nlink), (2, 2));
    assert_eq!(a.inode, b.inode);
    assert_eq!(a.mtime, 1_234_567_890);

    // Directories: "." and ".." plus one link per subdirectory. The root
    // has no inode node in a mkfs.jffs2 image; the driver's defaults apply.
    let a = stat(&mut fs, dev, "/");
    assert_eq!(
        (a.kind, a.mode, a.nlink, a.inode),
        (EntryKind::Dir, 0o755, 5, 1)
    );
    assert_eq!((a.uid, a.gid), (0, 0));
    let a = stat(&mut fs, dev, "dir/sub");
    assert_eq!((a.kind, a.mode, a.nlink), (EntryKind::Dir, 0o750, 3));
    assert_eq!((a.uid, a.gid, a.mtime), (65534, 65533, 1_000_000_000));
    assert_eq!(stat(&mut fs, dev, "empty_dir").nlink, 2);

    let a = stat(&mut fs, dev, "link");
    assert_eq!((a.kind, a.mode, a.size), (EntryKind::Symlink, 0o777, 9));
    assert_eq!(Jffs2::read_symlink(&fs, dev, "link").unwrap(), "hello.txt");
    assert_eq!(
        Jffs2::read_symlink(&fs, dev, "dir/sub/uplink").unwrap(),
        "../../hello.txt"
    );

    // mkfs.jffs2 writes device numbers in the old 16-bit encoding.
    let a = stat(&mut fs, dev, "dev/console");
    assert_eq!(
        (a.kind, a.mode, a.rdev),
        (EntryKind::Char, 0o600, 5 << 8 | 1)
    );
    assert_eq!((a.uid, a.gid), (0, 5));
    let a = stat(&mut fs, dev, "dev/sda");
    assert_eq!((a.kind, a.mode, a.rdev), (EntryKind::Block, 0o660, 8 << 8));
    let a = stat(&mut fs, dev, "dev/ttyS0");
    assert_eq!(
        (a.kind, a.rdev, a.uid, a.gid),
        (EntryKind::Char, 204 << 8 | 64, 1, 2)
    );
    assert_eq!(stat(&mut fs, dev, "fifo").kind, EntryKind::Fifo);

    // Seeking, across node boundaries and at both ends.
    let want = text();
    let mut r = fs.open_file_reader(dev, "text.txt").unwrap();
    let mut x = 99;
    for _ in 0..200 {
        let at = lcg(&mut x) as usize % want.len();
        let len = (lcg(&mut x) as usize % 6000).min(want.len() - at);
        let mut got = vec![0; len];
        r.seek(SeekFrom::Start(at as u64)).unwrap();
        r.read_exact(&mut got).unwrap();
        assert_eq!(got, want[at..at + len], "at {at} len {len}");
    }
    assert_eq!(r.seek(SeekFrom::End(-5)).unwrap(), 19795);
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"ture\n");
    r.seek(SeekFrom::End(10)).unwrap();
    assert_eq!(r.read(&mut [0; 8]).unwrap(), 0);
    assert!(r.seek(SeekFrom::Current(-1_000_000)).is_err());
    drop(r);

    // Wrong kinds and missing paths are errors, not panics.
    assert!(fs.open_file_reader(dev, "dir").is_err());
    assert!(fs.open_file_reader(dev, "missing").is_err());
    assert!(fs.list_path(dev, "hello.txt").is_err());
    assert!(fs.list_path(dev, "hello.txt/x").is_err());
    assert!(Jffs2::read_symlink(&fs, dev, "hello.txt").is_err());

    // Through the `Filesystem` trait.
    let fs: &mut dyn Filesystem = &mut fs;
    assert_eq!(fs.list(dev, Path::new("/dir/sub")).unwrap().len(), 2);
    let mut out = Vec::new();
    let mut h = fs.open_file_ro(dev, Path::new("/hello.txt")).unwrap();
    assert_eq!(h.len(), 13);
    h.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"hello, jffs2\n");
    drop(h);
    assert_eq!(
        fs.read_symlink(dev, Path::new("/link")).unwrap(),
        Path::new("hello.txt")
    );
    let st = fs.statfs(dev).unwrap();
    assert_eq!(st.block_size, 4096);
    assert_eq!(st.blocks, bytes.len() as u64 / 4096);
    assert_eq!((st.blocks_free, st.name_max), (0, 254));
    // 19 names, one of them a second link, plus the root.
    assert_eq!(st.inodes, 19);
    assert!(fs.remove(dev, Path::new("/hello.txt")).is_err());
}

#[test]
fn big_endian_rtime_image() {
    check_tree(BE_RTIME, true, 0o640);
    assert_eq!(open(BE_RTIME).0.erase_size(), Some(0x2000));
}

#[test]
fn big_endian_uncompressed_small_pages() {
    check_tree(BE_NONE, true, 0o640);
    // 1 KiB nodes, seven 8 KiB blocks each starting with a cleanmarker.
    assert_eq!(BE_NONE.len(), 7 * 0x2000);
    assert_eq!(open(BE_NONE).0.erase_size(), Some(0x2000));
}

/// Summary nodes repeat the block's own nodes; the tree is the same.
#[test]
fn summary_nodes_are_skipped() {
    // sumtool did write a summary: its end marker closes the first block.
    assert_eq!(BE_SUM[0x2000 - 4..0x2000], 0x0285_1885u32.to_be_bytes());
    check_tree(BE_SUM, true, 0o640);
}

#[cfg(feature = "gzip")]
#[test]
fn little_endian_zlib_image_with_xattrs() {
    check_tree(LE_ZLIB, false, 0o660);

    let (mut fs, mut dev) = open(LE_ZLIB);
    let dev = &mut dev;
    let pairs = |fs: &mut Jffs2, dev: &mut MemoryBackend, path: &str| {
        let mut v: Vec<(String, Vec<u8>)> = fs
            .list_xattrs(dev, Path::new(path))
            .unwrap()
            .into_iter()
            .map(|p| (p.name, p.value))
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        pairs(&mut fs, dev, "hello.txt"),
        [("user.comment".to_string(), b"fixture".to_vec())]
    );
    // The hard link is the same inode.
    assert_eq!(pairs(&mut fs, dev, "dir/hardlink.txt").len(), 1);
    // `setfacl -m u:1000:rw,g:100:r` on a 0640 file, in the kernel's
    // xattr encoding: version 2, then (tag, perm, id) entries.
    let acl = |entries: &[(u16, u16, u32)]| {
        let mut v = 2u32.to_le_bytes().to_vec();
        for &(tag, perm, id) in entries {
            v.extend(tag.to_le_bytes());
            v.extend(perm.to_le_bytes());
            v.extend(id.to_le_bytes());
        }
        v
    };
    const NONE: u32 = u32::MAX;
    assert_eq!(
        pairs(&mut fs, dev, "text.txt"),
        [
            (
                "system.posix_acl_access".to_string(),
                acl(&[
                    (0x01, 6, NONE),
                    (0x02, 6, 1000),
                    (0x04, 4, NONE),
                    (0x08, 4, 100),
                    (0x10, 6, NONE),
                    (0x20, 0, NONE)
                ])
            ),
            ("user.bin".to_string(), vec![0x00, 0x01, 0x7f, 0x80, 0xff]),
        ]
    );
    // `setfacl -d -m u:1000:rwx` on a 0755 directory.
    assert_eq!(
        pairs(&mut fs, dev, "dir"),
        [
            (
                "system.posix_acl_default".to_string(),
                acl(&[
                    (0x01, 7, NONE),
                    (0x02, 7, 1000),
                    (0x04, 5, NONE),
                    (0x10, 7, NONE),
                    (0x20, 5, NONE)
                ])
            ),
            ("user.dirattr".to_string(), b"d".to_vec()),
        ]
    );
    assert!(pairs(&mut fs, dev, "rand.bin").is_empty());
    assert!(pairs(&mut fs, dev, "/").is_empty());
    assert!(fs.list_xattrs(dev, Path::new("missing")).is_err());
}

#[cfg(feature = "lzo")]
#[test]
fn little_endian_lzo_image() {
    check_tree(LE_LZO, false, 0o640);
}

#[cfg(feature = "lzma")]
#[test]
fn little_endian_openwrt_lzma_image() {
    // Built from the tree after `setfacl`: the mask shows in the mode.
    check_tree(LE_LZMA, false, 0o660);
}

/// Without the codec, everything but the compressed files still reads and
/// the error names the feature to enable.
#[cfg(not(feature = "gzip"))]
#[test]
fn missing_codec_is_reported() {
    let (fs, mut dev) = open(LE_ZLIB);
    assert_eq!(read(&fs, &mut dev, "hello.txt"), b"hello, jffs2\n");
    assert_eq!(read(&fs, &mut dev, "rand.bin"), random());
    let mut r = fs.open_file_reader(&mut dev, "text.txt").unwrap();
    let err = r.read(&mut [0; 16]).unwrap_err().to_string();
    assert!(err.contains("gzip"), "{err}");
}

/// Which compressors the reference images actually exercise.
#[test]
fn fixtures_use_the_intended_compressors() {
    fn ids(img: &[u8], big: bool) -> Vec<u8> {
        let u16_at = |p: usize| {
            let w = [img[p], img[p + 1]];
            if big {
                u16::from_be_bytes(w)
            } else {
                u16::from_le_bytes(w)
            }
        };
        let u32_at = |p: usize| {
            let w = [img[p], img[p + 1], img[p + 2], img[p + 3]];
            if big {
                u32::from_be_bytes(w)
            } else {
                u32::from_le_bytes(w)
            }
        };
        let mut seen = Vec::new();
        let mut p = 0;
        while p + 12 <= img.len() {
            if u16_at(p) != 0x1985 {
                p += 4;
                continue;
            }
            if u16_at(p + 2) == 0xe002 && !seen.contains(&img[p + 56]) {
                seen.push(img[p + 56]);
            }
            p += (u32_at(p + 4) as usize + 3) & !3;
        }
        seen.sort();
        seen
    }
    assert_eq!(ids(LE_ZLIB, false), [0, 6]);
    assert_eq!(ids(BE_RTIME, true), [0, 2]);
    assert_eq!(ids(BE_SUM, true), [0, 2]);
    assert_eq!(ids(LE_LZO, false), [0, 7]);
    assert_eq!(ids(LE_LZMA, false), [0, 8]);
    assert_eq!(ids(BE_NONE, true), [0]);
}

// ---- hand-built images ----------------------------------------------------

/// The CRC of JFFS2: CRC-32 polynomial, zero seed, no final inversion.
fn crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// One inode node.
#[derive(Clone, Copy)]
struct Ino<'a> {
    ino: u32,
    version: u32,
    mode: u32,
    uid: u16,
    gid: u16,
    isize: u32,
    time: u32,
    offset: u32,
    dsize: u32,
    compr: u8,
    data: &'a [u8],
}

impl<'a> Ino<'a> {
    /// A stored fragment of a regular file.
    fn data(ino: u32, version: u32, isize: u32, offset: u32, data: &'a [u8]) -> Self {
        Self {
            ino,
            version,
            mode: REG,
            uid: 0,
            gid: 0,
            isize,
            time: version.wrapping_mul(100),
            offset,
            dsize: data.len() as u32,
            compr: 0,
            data,
        }
    }

    /// A node without content: metadata only.
    fn meta(ino: u32, version: u32, mode: u32, isize: u32) -> Self {
        Self {
            mode,
            ..Self::data(ino, version, isize, 0, &[])
        }
    }
}

/// A flash image under construction.
struct Img {
    big: bool,
    buf: Vec<u8>,
}

impl Img {
    fn new(big: bool) -> Self {
        Self {
            big,
            buf: Vec::new(),
        }
    }

    fn h(&self, v: u16) -> [u8; 2] {
        if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    }

    fn w(&self, v: u32) -> [u8; 4] {
        if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    }

    fn header(&self, ty: u16, totlen: usize) -> Vec<u8> {
        let mut n = Vec::new();
        n.extend(self.h(0x1985));
        n.extend(self.h(ty));
        n.extend(self.w(totlen as u32));
        n.extend(self.w(crc(&n)));
        n
    }

    fn dirent_node(&self, pino: u32, version: u32, ino: u32, name: &[u8], ty: u8) -> Vec<u8> {
        let mut n = self.header(0xe001, 40 + name.len());
        n.extend(self.w(pino));
        n.extend(self.w(version));
        n.extend(self.w(ino));
        n.extend(self.w(version.wrapping_mul(1000))); // mctime
        n.extend([name.len() as u8, ty, 0, 0]);
        n.extend(self.w(crc(&n)));
        n.extend(self.w(crc(name)));
        n.extend(name);
        n
    }

    fn inode_node(&self, i: Ino) -> Vec<u8> {
        let mut n = self.header(0xe002, 68 + i.data.len());
        n.extend(self.w(i.ino));
        n.extend(self.w(i.version));
        n.extend(self.w(i.mode));
        n.extend(self.h(i.uid));
        n.extend(self.h(i.gid));
        n.extend(self.w(i.isize));
        n.extend(self.w(i.time.wrapping_add(1))); // atime
        n.extend(self.w(i.time.wrapping_add(2))); // mtime
        n.extend(self.w(i.time.wrapping_add(3))); // ctime
        n.extend(self.w(i.offset));
        n.extend(self.w(i.data.len() as u32));
        n.extend(self.w(i.dsize));
        n.extend([i.compr, 0, 0, 0]);
        // The node CRC covers everything before the two CRC fields.
        let node_crc = crc(&n);
        n.extend(self.w(crc(i.data)));
        n.extend(self.w(node_crc));
        n.extend(i.data);
        n
    }

    fn xattr_node(&self, xid: u32, version: u32, prefix: u8, name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut data = name.to_vec();
        data.push(0);
        data.extend(value);
        let mut n = self.header(0xe008, (32 + data.len() + 3) & !3);
        n.extend(self.w(xid));
        n.extend(self.w(version));
        n.extend([prefix, name.len() as u8]);
        n.extend(self.h(value.len() as u16));
        n.extend(self.w(crc(&data)));
        n.extend(self.w(crc(&n)));
        n.extend(data);
        n
    }

    fn xref_node(&self, ino: u32, xid: u32, seq: u32) -> Vec<u8> {
        let mut n = self.header(0xe009, 28);
        n.extend(self.w(ino));
        n.extend(self.w(xid));
        n.extend(self.w(seq));
        n.extend(self.w(crc(&n)));
        n
    }

    /// Append a node, padded to four bytes as on flash. Returns its offset.
    fn push(&mut self, node: Vec<u8>) -> usize {
        let at = self.buf.len();
        self.buf.extend(node);
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0xff);
        }
        at
    }

    fn cleanmarker(&mut self) {
        let n = self.header(0x2003, 12);
        self.push(n);
    }

    fn dirent(&mut self, pino: u32, version: u32, ino: u32, name: &str, ty: u8) -> usize {
        let n = self.dirent_node(pino, version, ino, name.as_bytes(), ty);
        self.push(n)
    }

    fn inode(&mut self, i: Ino) -> usize {
        let n = self.inode_node(i);
        self.push(n)
    }

    /// A whole stored file under the root: dirent plus one node.
    fn file(&mut self, ino: u32, name: &str, data: &[u8]) {
        self.dirent(1, ino, ino, name, DT_REG);
        self.inode(Ino::data(ino, 1, data.len() as u32, 0, data));
    }

    /// Clear the accurate bit of the node at `at`: obsolete it the way the
    /// driver does on NOR flash.
    fn obsolete(&mut self, at: usize) {
        let high = if self.big { at + 2 } else { at + 3 };
        self.buf[high] &= !0x20;
    }

    fn open(&self) -> (Jffs2, MemoryBackend) {
        open(&self.buf)
    }
}

/// Create, overwrite, truncate, extend: the nodes a mounted filesystem
/// would log. On NAND none of the superseded nodes is marked obsolete; on
/// NOR they are. Either way the content is the same, and the data beyond
/// the intermediate truncation does not come back.
#[test]
fn overwrite_truncate_extend_history() {
    let a = [b'A'; 4096];
    let b = [b'B'; 4096];
    let c = [b'C'; 1000];
    let d = [b'D'; 100];
    let mut want = vec![b'A'; 2000];
    want.extend([b'C'; 500]);
    want.extend([0; 3500]);
    want.extend(d);

    for big in [false, true] {
        for nor in [false, true] {
            // Also in reverse physical order: only versions count.
            for reverse in [false, true] {
                let mut img = Img::new(big);
                let nodes = [
                    // write 8192 bytes
                    img.inode_node(Ino::data(2, 1, 4096, 0, &a)),
                    img.inode_node(Ino::data(2, 2, 8192, 4096, &b)),
                    // overwrite 2000..3000
                    img.inode_node(Ino::data(2, 3, 8192, 2000, &c)),
                    // truncate to 2500
                    img.inode_node(Ino::meta(2, 4, REG, 2500)),
                    // write at 6000: first the hole 2500..6000, then data
                    img.inode_node(Ino {
                        dsize: 3500,
                        compr: 1,
                        ..Ino::data(2, 5, 6000, 2500, &[])
                    }),
                    img.inode_node(Ino::data(2, 6, 6100, 6000, &d)),
                    // chmod + chown
                    img.inode_node(Ino {
                        uid: 7,
                        gid: 8,
                        ..Ino::meta(2, 7, 0o100600, 6100)
                    }),
                ];
                img.cleanmarker();
                img.dirent(1, 1, 2, "f", DT_REG);
                let mut at = Vec::new();
                if reverse {
                    for n in nodes.into_iter().rev() {
                        at.insert(0, img.push(n));
                    }
                } else {
                    for n in nodes {
                        at.push(img.push(n));
                    }
                }
                if nor {
                    // What the truncation and the last setattr obsoleted.
                    img.obsolete(at[1]);
                    img.obsolete(at[3]);
                }
                let (mut fs, mut dev) = img.open();
                assert_eq!(read(&fs, &mut dev, "f"), want, "big {big} nor {nor}");
                let s = stat(&mut fs, &mut dev, "f");
                assert_eq!((s.size, s.mode, s.uid, s.gid), (6100, 0o600, 7, 8));
                assert_eq!((s.atime, s.mtime, s.ctime), (701, 702, 703));
                assert_eq!(s.nlink, 1);
            }
        }
    }
}

/// A truncation that is the last word cuts the file, even though the
/// nodes beyond it are still valid on the medium.
#[test]
fn final_truncation_and_short_fragments() {
    let mut img = Img::new(false);
    img.dirent(1, 1, 2, "cut", DT_REG);
    img.inode(Ino::data(2, 1, 4096, 0, &[b'A'; 4096]));
    img.inode(Ino::data(2, 2, 8192, 4096, &[b'B'; 4096]));
    img.inode(Ino::meta(2, 3, REG, 5000));
    // Truncated to nothing.
    img.dirent(1, 2, 3, "gone", DT_REG);
    img.inode(Ino::data(3, 1, 10, 0, b"0123456789"));
    img.inode(Ino::meta(3, 2, REG, 0));
    // The recorded size exceeds what the nodes supply: as in the driver,
    // the file ends with its last fragment.
    img.dirent(1, 3, 4, "short", DT_REG);
    img.inode(Ino::data(4, 1, 100_000, 0, b"abc"));
    // A hole in the middle that no node covers reads as zeros.
    img.dirent(1, 4, 5, "gap", DT_REG);
    img.inode(Ino::data(5, 1, 3, 0, b"abc"));
    img.inode(Ino::data(5, 2, 9003, 9000, b"xyz"));
    let (mut fs, mut dev) = img.open();

    let mut want = vec![b'A'; 4096];
    want.extend([b'B'; 904]);
    assert_eq!(read(&fs, &mut dev, "cut"), want);
    assert_eq!(read(&fs, &mut dev, "gone"), b"");
    assert_eq!(stat(&mut fs, &mut dev, "gone").size, 0);
    assert_eq!(read(&fs, &mut dev, "short"), b"abc");
    assert_eq!(stat(&mut fs, &mut dev, "short").size, 3);
    let mut want = b"abc".to_vec();
    want.resize(9000, 0);
    want.extend(b"xyz");
    assert_eq!(read(&fs, &mut dev, "gap"), want);
}

/// Overlapping and partial fragments: every byte shows the newest node
/// that covers it.
#[test]
fn overlapping_fragments_by_version() {
    let mut x = 5;
    for round in 0..40u32 {
        let mut img = Img::new(round.is_multiple_of(2));
        img.dirent(1, 1, 2, "f", DT_REG);
        let mut want = vec![0u8; 3000];
        let mut nodes = Vec::new();
        for version in 1..=30u32 {
            let at = lcg(&mut x) as usize % 2900;
            let len = 1 + lcg(&mut x) as usize % (3000 - at).min(700);
            let fill = vec![version as u8 + b'@'; len];
            want[at..at + len].copy_from_slice(&fill);
            nodes.push(img.inode_node(Ino::data(2, version, 3000, at as u32, &fill)));
        }
        // The newest node declares the size; everything is covered up to
        // the highest byte written, the rest is cut or missing.
        let end = 3000;
        nodes.push(img.inode_node(Ino::data(2, 31, end, 2999, b"!")));
        want[2999] = b'!';
        // Physical order is unrelated to version order.
        while !nodes.is_empty() {
            let i = lcg(&mut x) as usize % nodes.len();
            img.push(nodes.swap_remove(i));
        }
        let (fs, mut dev) = img.open();
        assert_eq!(read(&fs, &mut dev, "f"), want, "round {round}");
    }
}

#[test]
fn dirent_versions_unlink_and_rename() {
    let mut img = Img::new(true);
    img.cleanmarker();
    // The root has an inode node here; its times lose to newer dirents.
    img.inode(Ino {
        uid: 3,
        ..Ino::meta(1, 2, 0o040711, 0)
    });
    img.file(2, "kept", b"kept");
    // created, then unlinked
    img.dirent(1, 10, 3, "deleted", DT_REG);
    img.inode(Ino::data(3, 1, 4, 0, b"dead"));
    img.dirent(1, 11, 0, "deleted", 0);
    // unlinked, then created again under the same name
    img.dirent(1, 12, 4, "again", DT_REG);
    img.inode(Ino::data(4, 1, 3, 0, b"old"));
    img.dirent(1, 13, 0, "again", 0);
    img.dirent(1, 14, 5, "again", DT_REG);
    img.inode(Ino::data(5, 1, 3, 0, b"new"));
    // renamed: new name linked, old name unlinked
    img.dirent(1, 15, 6, "before", DT_REG);
    img.inode(Ino::data(6, 1, 5, 0, b"moved"));
    img.dirent(1, 16, 6, "after", DT_REG);
    img.dirent(1, 17, 0, "before", 0);
    // The deletion is physically first: versions decide, not positions.
    img.dirent(1, 21, 0, "late", 0);
    img.dirent(1, 20, 7, "late", DT_REG);
    img.inode(Ino::data(7, 1, 1, 0, b"x"));
    // Equal versions: the node scanned last replaces the earlier one.
    img.dirent(1, 30, 2, "tie", DT_REG);
    img.dirent(1, 30, 5, "tie", DT_REG);
    // An entry whose inode has no node at all does not exist.
    img.dirent(1, 31, 99, "dangling", DT_REG);
    // Names that cannot be path components are not listed.
    img.dirent(1, 32, 2, "..", DT_REG);
    img.dirent(1, 33, 2, ".", DT_REG);
    img.dirent(1, 34, 2, "a/b", DT_REG);
    // The driver cuts a name at its first NUL.
    img.dirent(1, 35, 2, "nul\0tail", DT_REG);
    let (mut fs, mut dev) = img.open();

    assert_eq!(
        names(&fs, &mut dev, "/"),
        ["after", "again", "kept", "nul", "tie"]
    );
    assert_eq!(read(&fs, &mut dev, "again"), b"new");
    assert_eq!(read(&fs, &mut dev, "after"), b"moved");
    assert_eq!(read(&fs, &mut dev, "tie"), b"new");
    assert_eq!(read(&fs, &mut dev, "nul"), b"kept");
    assert!(fs.open_file_reader(&mut dev, "deleted").is_err());
    assert!(fs.open_file_reader(&mut dev, "before").is_err());
    // "kept" and "nul"; "again" and "tie".
    assert_eq!(stat(&mut fs, &mut dev, "kept").nlink, 2);
    assert_eq!(stat(&mut fs, &mut dev, "again").nlink, 2);
    assert_eq!(stat(&mut fs, &mut dev, "after").nlink, 1);
    // Root: own node for mode and owner, newest dirent (version 35) for
    // the modification time.
    let root = stat(&mut fs, &mut dev, "/");
    assert_eq!((root.mode, root.uid, root.nlink), (0o711, 3, 2));
    assert_eq!((root.atime, root.mtime, root.ctime), (201, 35_000, 35_000));
    // Unlinked inodes are not counted.
    assert_eq!(fs.statfs(&mut dev).unwrap().inodes, 4);
}

#[test]
fn obsolete_corrupt_and_misplaced_nodes() {
    let mut img = Img::new(false);
    img.cleanmarker();
    img.dirent(1, 1, 2, "f", DT_REG);
    img.inode(Ino::data(2, 1, 8, 0, b"original"));
    // Newer nodes that must all be ignored:
    // obsolete (accurate bit cleared; the header CRC still matches)
    let at = img.inode(Ino::data(2, 2, 8, 0, b"obsolete"));
    img.obsolete(at);
    // bad data CRC
    let at = img.inode(Ino::data(2, 3, 8, 0, b"data-crc"));
    img.buf[at + 70] ^= 1;
    // bad node CRC
    let at = img.inode(Ino::data(2, 4, 8, 0, b"node-crc"));
    img.buf[at + 20] ^= 1;
    // bad header CRC
    let at = img.inode(Ino::data(2, 5, 8, 0, b"head-crc"));
    img.buf[at + 4] ^= 1;
    // offset beyond the size it declares
    img.inode(Ino::data(2, 6, 4, 8, b"past-end"));
    // An obsolete dirent, a dirent with a bad name CRC, a deletion with a
    // bad node CRC.
    let at = img.dirent(1, 2, 2, "obsolete", DT_REG);
    img.obsolete(at);
    let at = img.dirent(1, 3, 2, "badname", DT_REG);
    img.buf[at + 41] ^= 1;
    let at = img.dirent(1, 4, 0, "f", 0);
    img.buf[at + 13] ^= 1;
    // Dirty flash, old-format magic, garbage, an erased gap, padding and
    // an unknown node the driver would keep or delete.
    img.buf.extend([0; 8]);
    img.buf.extend([0x84, 0x19, 0, 0]);
    img.buf.extend(b"some garbage"[..12].iter());
    img.buf.extend([0xff; 64]);
    let pad = img.header(0x2004, 32);
    img.push(pad);
    img.buf.extend([0x5a; 20]);
    let unknown = img.header(0x6123, 16);
    img.push(unknown);
    img.buf.extend([0x5a; 4]);
    img.file(3, "after", b"still found");
    let (mut fs, mut dev) = img.open();

    assert_eq!(names(&fs, &mut dev, ""), ["after", "f"]);
    assert_eq!(read(&fs, &mut dev, "f"), b"original");
    assert_eq!(stat(&mut fs, &mut dev, "f").mtime, 102);
    assert_eq!(read(&fs, &mut dev, "after"), b"still found");
}

/// A damaged node is skipped as a whole: nodes that happen to lie in its
/// body (a JFFS2 image stored in a JFFS2 file) are not picked up.
#[test]
fn nodes_inside_a_damaged_node_stay_hidden() {
    let mut inner = Img::new(false);
    inner.file(9, "ghost", b"boo");
    for damaged in [false, true] {
        let mut img = Img::new(false);
        img.dirent(1, 1, 2, "outer", DT_REG);
        img.inode(Ino::data(2, 1, 3, 0, b"old"));
        let at = img.inode(Ino::data(2, 2, inner.buf.len() as u32, 0, &inner.buf));
        if damaged {
            img.buf[at + 64] ^= 0xff; // node CRC
        }
        img.file(3, "next", b"n");
        let (fs, mut dev) = img.open();
        assert_eq!(names(&fs, &mut dev, ""), ["next", "outer"]);
        let want = if damaged { &b"old"[..] } else { &inner.buf[..] };
        assert_eq!(read(&fs, &mut dev, "outer"), want);
    }
}

/// Nodes never cross an erase block boundary; what looks like one that
/// does is garbage.
#[test]
fn erase_block_boundaries() {
    let mut img = Img::new(true);
    img.cleanmarker();
    img.dirent(1, 1, 2, "f", DT_REG);
    img.inode(Ino::data(2, 1, 4, 0, b"good"));
    img.buf.resize(0x1000 - 40, 0xff);
    // Starts 40 bytes before the 4 KiB boundary and runs across it.
    img.inode(Ino::data(2, 2, 6, 0, b"across"));
    img.buf.resize(0x2000, 0xff);
    img.cleanmarker();
    img.file(3, "g", b"second block");

    // Detection takes the node at its word: 4 KiB blocks are ruled out.
    let (fs, mut dev) = img.open();
    assert_eq!(fs.erase_size(), Some(0x2000));
    assert_eq!(read(&fs, &mut dev, "f"), b"across");

    let options = Options {
        erase_size: Some(0x1000),
        ..Options::default()
    };
    let fs = Jffs2::open_with(&mut dev, options).unwrap();
    assert_eq!(fs.erase_size(), Some(0x1000));
    assert_eq!(read(&fs, &mut dev, "f"), b"good");
    assert_eq!(read(&fs, &mut dev, "g"), b"second block");

    // Erase blocks that are no power of two, as on DataFlash.
    let options = Options {
        erase_size: Some(0x1080),
        ..Options::default()
    };
    let fs = Jffs2::open_with(&mut dev, options).unwrap();
    assert_eq!(read(&fs, &mut dev, "f"), b"across");

    for bad in [0, 8, 0x1002] {
        let options = Options {
            erase_size: Some(bad),
            ..Options::default()
        };
        assert!(matches!(
            Jffs2::open_with(&mut dev, options),
            Err(Error::InvalidArgument(_))
        ));
    }
    // The wrong byte order finds nothing.
    let options = Options {
        big_endian: Some(false),
        ..Options::default()
    };
    assert!(Jffs2::open_with(&mut dev, options).is_err());
}

#[test]
fn special_inodes() {
    for big in [false, true] {
        let mut img = Img::new(big);
        let dev_node = |img: &Img, ino, mode, data: &[u8]| {
            img.inode_node(Ino {
                mode,
                ..Ino::data(ino, 1, 0, 0, data)
            })
        };
        // Old encoding: 16 bits, major << 8 | minor.
        img.dirent(1, 1, 2, "old", 2);
        let n = dev_node(&img, 2, 0o020600, &img.h(4 << 8 | 65));
        img.push(n);
        // New encoding: 32 bits, minor bits 8.. above the 12-bit major.
        let (major, minor) = (259u32, 0x12345u32);
        let new = (minor & 0xff) | major << 8 | (minor & !0xff) << 12;
        img.dirent(1, 2, 3, "new", 6);
        let n = dev_node(&img, 3, 0o060640, &img.w(new));
        img.push(n);
        // A device whose node was rewritten by chown: the newest counts.
        img.dirent(1, 3, 4, "rewritten", 2);
        let n = dev_node(&img, 4, 0o020600, &img.h(1 << 8 | 3));
        img.push(n);
        img.inode(Ino {
            mode: 0o020666,
            uid: 9,
            ..Ino::data(4, 2, 0, 0, &img.h(1 << 8 | 5))
        });
        // Malformed device numbers.
        img.dirent(1, 4, 5, "bad", 2);
        let n = dev_node(&img, 5, 0o020600, b"abc");
        img.push(n);
        img.dirent(1, 5, 6, "none", 2);
        img.inode(Ino::meta(6, 1, 0o020600, 0));
        // Socket, fifo, an unknown type.
        img.dirent(1, 6, 7, "sock", 12);
        img.inode(Ino::meta(7, 1, 0o140755, 0));
        img.dirent(1, 7, 8, "fifo", 1);
        img.inode(Ino::meta(8, 1, 0o010644, 0));
        img.dirent(1, 8, 9, "odd", 0);
        img.inode(Ino::meta(9, 1, 0o770, 0));
        // Symlinks: plain, rewritten, with a wrong size field, too long,
        // without a target.
        img.dirent(1, 9, 10, "link", 10);
        img.inode(Ino {
            mode: LNK,
            ..Ino::data(10, 1, 6, 0, b"target")
        });
        img.dirent(1, 10, 11, "relinked", 10);
        img.inode(Ino {
            mode: LNK,
            ..Ino::data(11, 1, 3, 0, b"old")
        });
        img.inode(Ino {
            mode: LNK,
            ..Ino::data(11, 2, 0, 0, b"newer/target")
        });
        img.dirent(1, 11, 12, "long", 10);
        let long = vec![b'x'; 5000];
        img.inode(Ino {
            mode: LNK,
            ..Ino::data(12, 1, 5000, 0, &long)
        });
        img.dirent(1, 12, 13, "empty", 10);
        img.inode(Ino::meta(13, 1, LNK, 0));
        let (mut fs, mut dev) = img.open();
        let dev = &mut dev;

        let a = stat(&mut fs, dev, "old");
        assert_eq!(
            (a.kind, a.rdev, a.mode),
            (EntryKind::Char, 4 << 8 | 65, 0o600)
        );
        let a = stat(&mut fs, dev, "new");
        assert_eq!((a.kind, a.rdev, a.mode), (EntryKind::Block, new, 0o640));
        let a = stat(&mut fs, dev, "rewritten");
        assert_eq!((a.rdev, a.mode, a.uid), (1 << 8 | 5, 0o666, 9));
        assert!(fs.getattr(dev, Path::new("bad")).is_err());
        assert!(fs.getattr(dev, Path::new("none")).is_err());
        assert_eq!(stat(&mut fs, dev, "sock").kind, EntryKind::Socket);
        assert_eq!(stat(&mut fs, dev, "fifo").kind, EntryKind::Fifo);
        assert_eq!(stat(&mut fs, dev, "odd").kind, EntryKind::Unknown);
        // A listing does not need the device numbers.
        assert_eq!(fs.list_path(dev, "/").unwrap().len(), 12);

        assert_eq!(Jffs2::read_symlink(&fs, dev, "link").unwrap(), "target");
        assert_eq!(
            Jffs2::read_symlink(&fs, dev, "relinked").unwrap(),
            "newer/target"
        );
        assert_eq!(stat(&mut fs, dev, "relinked").size, 12);
        assert!(Jffs2::read_symlink(&fs, dev, "long").is_err());
        assert!(Jffs2::read_symlink(&fs, dev, "empty").is_err());
        assert!(Jffs2::read_symlink(&fs, dev, "fifo").is_err());
    }
}

#[test]
fn directories_links_and_loops() {
    let mut img = Img::new(false);
    // d (ino 2) with two subdirectories and a file linked three times.
    img.dirent(1, 1, 2, "d", DT_DIR);
    img.inode(Ino::meta(2, 1, DIR, 0));
    img.dirent(2, 1, 3, "s1", DT_DIR);
    img.inode(Ino::meta(3, 1, DIR, 0));
    img.dirent(2, 2, 4, "s2", DT_DIR);
    img.inode(Ino::meta(4, 1, 0o040700, 0));
    img.inode(Ino::data(5, 1, 2, 0, b"hl"));
    img.dirent(1, 2, 5, "l1", DT_REG);
    img.dirent(2, 3, 5, "l2", DT_REG);
    img.dirent(3, 1, 5, "l3", DT_REG);
    // A directory that only its entries prove: the driver makes one up.
    img.dirent(1, 3, 6, "implied", DT_DIR);
    img.dirent(6, 5, 5, "l4", DT_REG);
    // Loops: s1 holds d again, and itself. A directory is entered once.
    img.dirent(3, 2, 2, "up", DT_DIR);
    img.dirent(3, 3, 3, "self", DT_DIR);
    img.dirent(3, 4, 1, "root", DT_DIR);
    // A second name for s2: directories have one parent.
    img.dirent(1, 4, 4, "s2-again", DT_DIR);
    // An unreachable subtree.
    img.dirent(50, 1, 51, "orphan", DT_REG);
    img.inode(Ino::data(51, 1, 1, 0, b"o"));
    // Non-UTF-8 name: listed lossily and reachable under that name.
    let n = img.dirent_node(1, 5, 5, b"caf\xe9", DT_REG);
    img.push(n);
    let (mut fs, mut dev) = img.open();
    let dev = &mut dev;

    // The root is scanned first, so it keeps its name for s2.
    assert_eq!(
        names(&fs, dev, "/"),
        ["caf\u{fffd}", "d", "implied", "l1", "s2-again"]
    );
    assert_eq!(names(&fs, dev, "d"), ["l2", "s1"]);
    assert_eq!(names(&fs, dev, "d/s1"), ["l3"]);
    assert_eq!(names(&fs, dev, "implied"), ["l4"]);
    assert_eq!(read(&fs, dev, "caf\u{fffd}"), b"hl");
    assert_eq!(stat(&mut fs, dev, "d/s1/l3").nlink, 5);
    assert_eq!(stat(&mut fs, dev, "/").nlink, 5);
    assert_eq!(stat(&mut fs, dev, "d").nlink, 3);
    assert_eq!(stat(&mut fs, dev, "s2-again").mode, 0o700);
    let a = stat(&mut fs, dev, "implied");
    assert_eq!(
        (a.kind, a.mode, a.nlink, a.uid),
        (EntryKind::Dir, 0o755, 2, 0)
    );
    assert_eq!(a.mtime, 5000);
    assert!(fs.getattr(dev, Path::new("orphan")).is_err());
    // root, d, s1, s2, implied, the file.
    assert_eq!(fs.statfs(dev).unwrap().inodes, 6);
    assert!(walk(&mut fs, dev, "", 0) < 20);

    // A root that is not a directory is refused.
    let mut img = Img::new(false);
    img.inode(Ino::data(1, 1, 1, 0, b"x"));
    let mut dev = MemoryBackend::from_bytes(img.buf);
    assert!(matches!(Jffs2::open(&mut dev), Err(Error::InvalidImage(_))));
}

#[test]
fn xattr_versions_and_removal() {
    for big in [false, true] {
        let mut img = Img::new(big);
        let push = |img: &mut Img, n: Vec<u8>| img.push(n);
        img.file(2, "f", b"f");
        img.file(3, "g", b"g");
        // xattr 1, bound to both files; a newer version replaces the value.
        let n = img.xattr_node(1, 1, 1, b"shared", b"v1");
        push(&mut img, n);
        let n = img.xattr_node(1, 2, 1, b"shared", b"version two");
        push(&mut img, n);
        let n = img.xref_node(2, 1, 2);
        push(&mut img, n);
        let n = img.xref_node(3, 1, 4);
        push(&mut img, n);
        // xattr 2 on f, removed later: the odd sequence number wins.
        let n = img.xattr_node(2, 1, 5, b"gone", b"x");
        push(&mut img, n);
        let n = img.xref_node(2, 2, 6);
        push(&mut img, n);
        let n = img.xref_node(2, 2, 9);
        push(&mut img, n);
        // xattr 3 on f: removed, then bound again.
        let n = img.xattr_node(3, 1, 2, b"selinux", b"ctx\0");
        push(&mut img, n);
        let n = img.xref_node(2, 3, 11);
        push(&mut img, n);
        let n = img.xref_node(2, 3, 12);
        push(&mut img, n);
        // The same name set twice through different xattrs: the newer
        // binding (higher sequence) is the value.
        let n = img.xattr_node(4, 1, 5, b"twice", b"first");
        push(&mut img, n);
        let n = img.xattr_node(5, 1, 5, b"twice", b"second");
        push(&mut img, n);
        let n = img.xref_node(3, 5, 16);
        push(&mut img, n);
        let n = img.xref_node(3, 4, 14);
        push(&mut img, n);
        // An empty value; a binary name; an ACL in the JFFS2 encoding.
        let n = img.xattr_node(6, 1, 1, b"empty", b"");
        push(&mut img, n);
        let n = img.xref_node(3, 6, 18);
        push(&mut img, n);
        let mut acl = img.w(1).to_vec();
        for (tag, perm, id) in [
            (1u16, 7u16, None),
            (2, 5, Some(1234u32)),
            (4, 5, None),
            (0x10, 5, None),
            (0x20, 1, None),
        ] {
            acl.extend(img.h(tag));
            acl.extend(img.h(perm));
            if let Some(id) = id {
                acl.extend(img.w(id));
            }
        }
        let n = img.xattr_node(7, 1, 3, b"", &acl);
        push(&mut img, n);
        let n = img.xref_node(3, 7, 20);
        push(&mut img, n);
        // Ignored: a malformed ACL, an unknown name space, a binding to
        // a missing xattr, to a missing inode, damaged nodes.
        let n = img.xattr_node(8, 1, 4, b"", b"\x09\x09\x09");
        push(&mut img, n);
        let n = img.xref_node(3, 8, 22);
        push(&mut img, n);
        let n = img.xattr_node(9, 1, 77, b"what", b"?");
        push(&mut img, n);
        let n = img.xref_node(3, 9, 24);
        push(&mut img, n);
        let n = img.xref_node(3, 404, 26);
        push(&mut img, n);
        let n = img.xref_node(404, 1, 28);
        push(&mut img, n);
        let n = img.xattr_node(10, 1, 1, b"damaged", b"value");
        let at = push(&mut img, n);
        img.buf[at + 34] ^= 1;
        let n = img.xref_node(3, 10, 30);
        push(&mut img, n);
        let n = img.xattr_node(1, 9, 1, b"shared", b"bad crc");
        let at = push(&mut img, n);
        img.buf[at + 17] ^= 1;
        let (mut fs, mut dev) = img.open();

        let mut pairs = |path: &str| {
            let mut v: Vec<(String, Vec<u8>)> = fs
                .xattrs(&mut dev, path)
                .unwrap()
                .into_iter()
                .map(|p| (p.name, p.value))
                .collect();
            v.sort();
            v
        };
        let s = |name: &str, value: &[u8]| (name.to_string(), value.to_vec());
        assert_eq!(
            pairs("f"),
            [
                s("security.selinux", b"ctx\0"),
                s("user.shared", b"version two")
            ]
        );
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 7u16, u32::MAX),
            (2, 5, 1234),
            (4, 5, u32::MAX),
            (0x10, 5, u32::MAX),
            (0x20, 1, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perm.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        assert_eq!(
            pairs("g"),
            [
                s("system.posix_acl_access", &acl),
                s("trusted.twice", b"second"),
                s("user.empty", b""),
                s("user.shared", b"version two")
            ]
        );
        assert!(pairs("/").is_empty());
    }
}

/// Parse `jffs2_rubin.bin`: (compressor id, compressed, plain) records.
fn rubin_vectors() -> Vec<(u8, &'static [u8], &'static [u8])> {
    let mut out = Vec::new();
    let mut rest = RUBIN;
    while !rest.is_empty() {
        let id = rest[0];
        let n = u32::from_le_bytes(rest[1..5].try_into().unwrap()) as usize;
        let c = u32::from_le_bytes(rest[5..9].try_into().unwrap()) as usize;
        out.push((id, &rest[9..9 + c], &rest[9 + c..9 + c + n]));
        rest = &rest[9 + c + n..];
    }
    out
}

/// RUBINMIPS (3) and DYNRUBIN (5) against streams from the kernel encoder.
#[test]
fn rubin_reference_vectors() {
    let vectors = rubin_vectors();
    let ids: Vec<u8> = vectors.iter().map(|v| v.0).collect();
    assert_eq!(ids, [3, 3, 5, 5, 5]);
    for big in [false, true] {
        let mut img = Img::new(big);
        for (i, &(id, packed, plain)) in vectors.iter().enumerate() {
            let ino = i as u32 + 2;
            img.dirent(1, ino, ino, &format!("v{i}"), DT_REG);
            // Stored, then replaced in the middle by a compressed node at
            // an offset, so a compressed fragment is also read in part.
            img.inode(Ino::data(ino, 1, plain.len() as u32, 0, plain));
            img.inode(Ino {
                dsize: plain.len() as u32,
                compr: id,
                ..Ino::data(ino, 2, plain.len() as u32 + 100, 100, packed)
            });
            img.inode(Ino::data(ino, 3, plain.len() as u32 + 100, 150, b"--"));
        }
        let (fs, mut dev) = img.open();
        for (i, &(_, _, plain)) in vectors.iter().enumerate() {
            let mut want = plain[..100].to_vec();
            want.extend(plain);
            want[150..152].copy_from_slice(b"--");
            assert_eq!(read(&fs, &mut dev, &format!("v{i}")), want, "vector {i}");
        }
    }
}

/// The compressors no generator writes: ZERO (holes, also in the old
/// form with both sizes swapped) and COPY; and node bodies that do not
/// decode.
#[test]
fn zero_copy_and_undecodable_nodes() {
    let mut img = Img::new(false);
    img.dirent(1, 1, 2, "zero", DT_REG);
    img.inode(Ino::data(2, 1, 10, 0, b"0123456789"));
    img.inode(Ino {
        dsize: 4,
        compr: 1,
        ..Ino::data(2, 2, 10, 3, &[])
    });
    img.dirent(1, 2, 3, "copy", DT_REG);
    img.inode(Ino {
        compr: 4,
        ..Ino::data(3, 1, 6, 0, b"copied")
    });
    // A hole of nearly 4 GiB costs nothing.
    img.dirent(1, 3, 4, "huge", DT_REG);
    img.inode(Ino::data(4, 1, 4, 0, b"head"));
    img.inode(Ino {
        dsize: 0xffff_ff00,
        compr: 1,
        ..Ino::data(4, 2, 0xffff_ff04, 4, &[])
    });
    img.inode(Ino::data(4, 3, 0xffff_ff08, 0xffff_ff04, b"tail"));
    // Unknown compressor; stored data shorter than declared; a
    // decompressed size beyond the limit; truncated rtime.
    for (ino, name, compr, dsize, data) in [
        (5, "unknown", 0x40u8, 4u32, &b"data"[..]),
        (6, "shortstored", 0, 400, b"data"),
        (7, "toolarge", 2, 0x4000_0000, b"a\0"),
        (8, "shortrtime", 2, 100, b"a\x02b"),
        (9, "shortdyn", 5, 100, b"abc"),
        (10, "badzlib", 6, 100, b"not zlib"),
        (11, "badlzo", 7, 100, b"\xff\xff\xff\xff"),
        (12, "badlzma", 8, 100, b"\xff\xff\xff\xff\xff\xff"),
    ] {
        img.dirent(1, ino, ino, name, DT_REG);
        img.inode(Ino {
            dsize,
            compr,
            ..Ino::data(ino, 1, dsize, 0, data)
        });
    }
    let (mut fs, mut dev) = img.open();

    assert_eq!(read(&fs, &mut dev, "zero"), b"012\0\0\0\x00789");
    assert_eq!(read(&fs, &mut dev, "copy"), b"copied");
    assert_eq!(stat(&mut fs, &mut dev, "huge").size, 0xffff_ff08);
    let mut r = fs.open_file_reader(&mut dev, "huge").unwrap();
    let mut buf = [0xaa; 12];
    r.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"head\0\0\0\0\0\0\0\0");
    r.seek(SeekFrom::End(-8)).unwrap();
    let mut buf = Vec::new();
    r.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"\0\0\0\0tail");
    drop(r);
    for name in [
        "unknown",
        "shortstored",
        "toolarge",
        "shortrtime",
        "shortdyn",
        "badzlib",
        "badlzo",
        "badlzma",
    ] {
        let mut r = fs.open_file_reader(&mut dev, name).unwrap();
        assert!(r.read(&mut [0; 16]).is_err(), "{name}");
    }
}

// ---- detection --------------------------------------------------------------

#[test]
fn probe_rejects_foreign_data() {
    let probe = |bytes: Vec<u8>| jffs2::probe(&mut MemoryBackend::from_bytes(bytes)).unwrap();
    assert!(!probe(Vec::new()));
    assert!(!probe(vec![0x85, 0x19]));
    assert!(!probe(vec![0; 65536]));
    // Erased flash without a single node.
    assert!(!probe(vec![0xff; 65536]));
    assert!(Jffs2::open(&mut MemoryBackend::from_bytes(vec![0xff; 65536])).is_err());
    assert!(Jffs2::open(&mut MemoryBackend::from_bytes(Vec::new())).is_err());
    // Noise with the magic sprinkled all over, in both byte orders and
    // also right at the start.
    let mut x = 1;
    let mut noise: Vec<u8> = (0..65536).map(|_| lcg(&mut x) as u8).collect();
    for at in (0..noise.len()).step_by(64) {
        let magic = if at.is_multiple_of(128) {
            [0x85, 0x19]
        } else {
            [0x19, 0x85]
        };
        noise[at..at + 2].copy_from_slice(&magic);
    }
    assert!(!probe(noise.clone()));
    assert!(Jffs2::open(&mut MemoryBackend::from_bytes(noise)).is_err());
    // A node header with a wrong CRC, a text file, another filesystem.
    let mut img = Img::new(false);
    img.cleanmarker();
    let mut bad = img.buf.clone();
    bad[8] ^= 1;
    bad.resize(4096, 0xff);
    assert!(!probe(bad));
    assert!(!probe(text()));
    assert!(!probe(include_bytes!("romfs_basic.img").to_vec()));

    // Real images: as they are, after erased blocks, and when the first
    // node has been obsoleted.
    for img in [BE_RTIME, BE_NONE, BE_SUM, LE_ZLIB, LE_LZO, LE_LZMA] {
        assert!(probe(img.to_vec()));
        let mut late = vec![0xff; 0x20000];
        late.extend(img);
        assert!(probe(late.clone()));
        let (fs, mut dev) = open(&late);
        assert_eq!(read(&fs, &mut dev, "hello.txt"), b"hello, jffs2\n");
    }
    let mut first = Img::new(true);
    let at = first.dirent(1, 1, 0, "x", 0);
    first.obsolete(at);
    assert!(probe(first.buf));
    // Garbage in front: not claimed by `probe`, still readable on request.
    let mut dirty = b"junk".to_vec();
    dirty.extend(BE_RTIME);
    assert!(!probe(dirty.clone()));
    let mut dev = MemoryBackend::from_bytes(dirty);
    let fs = Jffs2::open(&mut dev).unwrap();
    assert_eq!(read(&fs, &mut dev, "hello.txt"), b"hello, jffs2\n");
}

/// A freshly erased, never written filesystem is a valid, empty one.
#[test]
fn empty_filesystem() {
    let mut img = Img::new(false);
    for _ in 0..4 {
        img.cleanmarker();
        let len = img.buf.len();
        img.buf.resize(len + 0x1000 - 12, 0xff);
    }
    let (mut fs, mut dev) = img.open();
    assert!(names(&fs, &mut dev, "/").is_empty());
    let root = stat(&mut fs, &mut dev, "");
    assert_eq!(
        (root.kind, root.mode, root.nlink),
        (EntryKind::Dir, 0o755, 2)
    );
    assert_eq!(fs.statfs(&mut dev).unwrap().blocks, 4);
}

// ---- robustness ---------------------------------------------------------------

/// Visit everything below `path`; returns the number of entries seen.
fn walk(fs: &mut Jffs2, dev: &mut MemoryBackend, path: &str, depth: u32) -> usize {
    let Ok(list) = fs.list_path(dev, path) else {
        return 0;
    };
    let mut seen = list.len();
    assert!(depth < 64, "runaway directory depth");
    for e in list {
        assert!(e.name != "." && e.name != ".." && !e.name.contains('/'));
        let p = format!("{path}/{}", e.name);
        let _ = fs.getattr(dev, Path::new(&p));
        let _ = fs.xattrs(dev, &p);
        match e.kind {
            EntryKind::Dir => seen += walk(fs, dev, &p, depth + 1),
            EntryKind::Symlink => {
                let _ = Jffs2::read_symlink(fs, dev, &p);
            }
            EntryKind::Regular => {
                if let Ok(mut r) = fs.open_file_reader(dev, &p) {
                    let len = r.len();
                    let mut sink = Vec::new();
                    let _ = (&mut r).take(1 << 18).read_to_end(&mut sink);
                    assert!(sink.len() as u64 <= len);
                    if r.seek(SeekFrom::End(-1)).is_ok() {
                        let _ = r.read(&mut [0; 64]);
                    }
                }
            }
            _ => {}
        }
    }
    seen
}

/// Probe, open and read whatever the bytes offer. Must not panic.
fn exercise(bytes: Vec<u8>) -> usize {
    let mut dev = MemoryBackend::from_bytes(bytes);
    let _ = jffs2::probe(&mut dev).unwrap();
    match Jffs2::open(&mut dev) {
        Ok(mut fs) => {
            let _ = fs.getattr(&mut dev, Path::new("/"));
            let _ = fs.statfs(&mut dev);
            walk(&mut fs, &mut dev, "", 0)
        }
        Err(_) => 0,
    }
}

#[test]
fn truncated_images_never_panic() {
    for img in [LE_ZLIB, BE_RTIME, BE_SUM, LE_LZO, LE_LZMA] {
        for len in (0..img.len()).step_by(97) {
            exercise(img[..len].to_vec());
        }
        for len in 0..200.min(img.len()) {
            exercise(img[..len].to_vec());
        }
    }
    // Every length of a small image: each node cut at each of its bytes.
    let mut img = Img::new(true);
    img.cleanmarker();
    img.file(2, "f", b"some file data");
    img.dirent(1, 9, 3, "l", 10);
    img.inode(Ino {
        mode: LNK,
        ..Ino::data(3, 1, 1, 0, b"f")
    });
    let n = img.xattr_node(1, 1, 1, b"a", b"b");
    img.push(n);
    let n = img.xref_node(2, 1, 2);
    img.push(n);
    assert_eq!(exercise(img.buf.clone()), 2);
    for len in 0..img.buf.len() {
        exercise(img.buf[..len].to_vec());
    }
}

#[test]
fn corrupted_images_never_panic() {
    // Flips across the whole of two real images...
    for img in [LE_ZLIB, BE_RTIME] {
        for at in (0..img.len()).step_by(31) {
            for mask in [0x01, 0xff] {
                let mut bad = img.to_vec();
                bad[at] ^= mask;
                exercise(bad);
            }
        }
    }
    // ...and every bit of the first bytes, where the metadata is dense.
    for at in 0..400 {
        for bit in 0..8 {
            let mut bad = BE_RTIME.to_vec();
            bad[at] ^= 1 << bit;
            exercise(bad);
        }
    }
}

/// CRC-valid nodes with hostile field values: flips never get past the
/// CRCs, so build the nodes instead.
#[test]
fn hostile_valid_nodes_never_panic() {
    const EDGE: [u32; 12] = [
        0,
        1,
        2,
        3,
        7,
        0x1000,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_fffe,
        0xffff_ffff,
        4096,
        68,
    ];
    const MODES: [u32; 9] = [
        REG,
        DIR,
        LNK,
        0o020600,
        0o060600,
        0o010600,
        0o140600,
        0,
        0xffff_ffff,
    ];
    let mut x = 2024;
    for round in 0..400 {
        let mut img = Img::new(round % 2 == 1);
        let mut pick = |from: &[u32]| from[lcg(&mut x) as usize % from.len()];
        let mut data = [0u8; 48];
        for _ in 0..40 {
            for b in &mut data {
                *b = pick(&[0, 1, 0x61, 0xff, 0x2f, 0x80]) as u8;
            }
            let len = pick(&[0, 1, 2, 4, 8, 13, 48]) as usize;
            // Few inode numbers, so that nodes collide and link up.
            let ino = pick(&[0, 1, 2, 3, 4, 5, 0xffff_ffff]);
            match pick(&[0, 0, 0, 1, 1, 2, 3, 4]) {
                0 => {
                    let i = Ino {
                        ino,
                        version: pick(&EDGE),
                        mode: pick(&MODES),
                        uid: 0,
                        gid: 0,
                        isize: pick(&EDGE),
                        time: 0,
                        offset: pick(&EDGE),
                        dsize: pick(&EDGE),
                        compr: pick(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xff]) as u8,
                        data: &data[..len],
                    };
                    let i = Ino {
                        // Mostly consistent with the driver's sanity check.
                        isize: if pick(&[0, 1, 2, 3]) == 0 {
                            i.isize
                        } else {
                            i.isize.max(i.offset)
                        },
                        ..i
                    };
                    img.inode(i);
                }
                1 => {
                    let names: [&[u8]; 7] = [b"a", b"b", b"", b".", b"..", b"a/b", &data[..len]];
                    let name = names[pick(&[0, 1, 2, 3, 4, 5, 6]) as usize];
                    let child = pick(&[0, 1, 2, 3, 4, 5, 0xffff_ffff]);
                    let n = img.dirent_node(ino, pick(&EDGE), child, name, pick(&EDGE) as u8);
                    img.push(n);
                }
                2 => {
                    let prefix = pick(&[0, 1, 2, 3, 4, 5, 6]) as u8;
                    let n = img.xattr_node(
                        pick(&[1, 2, 3]),
                        pick(&EDGE),
                        prefix,
                        &data[..len / 2],
                        &data[..len],
                    );
                    img.push(n);
                }
                3 => {
                    let n = img.xref_node(ino, pick(&[1, 2, 3, 9]), pick(&EDGE));
                    img.push(n);
                }
                _ => {
                    // A header promising a node of any length and type.
                    let n = img.header(
                        pick(&[
                            0x2003, 0x2004, 0x2006, 0xe001, 0xe002, 0xe008, 0xe009, 0xffff, 0,
                        ]) as u16,
                        pick(&EDGE) as usize,
                    );
                    img.push(n);
                    img.buf.extend(&data[..len & !3]);
                }
            }
        }
        exercise(img.buf);
    }
}

/// A hostile image cannot make the reader allocate or loop without bound:
/// a small image declaring huge sizes opens and reads quickly.
#[test]
fn declared_sizes_are_not_trusted() {
    let mut img = Img::new(false);
    // 2000 fragments of one file, all claiming the same megabyte, each
    // an rtime stream that would expand 128-fold.
    img.dirent(1, 1, 2, "bomb", DT_REG);
    let packed = [0u8, 255].repeat(64);
    for version in 1..=2000 {
        img.inode(Ino {
            dsize: 1 << 20,
            compr: 2,
            ..Ino::data(2, version, 1 << 20, 0, &packed)
        });
    }
    let (fs, mut dev) = img.open();
    let mut r = fs.open_file_reader(&mut dev, "bomb").unwrap();
    // The stream is too short for the size it declares.
    assert!(r.read(&mut [0; 16]).is_err());
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev =
        fstool::block::MemoryBackend::from_bytes(include_bytes!("jffs2_be_none.img").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Jffs2);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "jffs2");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
