//! Broadcom TRX reader tests.
//!
//! Fixtures come from the reference builders, OpenWrt firmware-utils
//! (commit ee373272) `trx` and `otrx`, compiled with gcc in a throw-away
//! `debian:trixie-slim` container by `tests/trx_mkfixtures.sh`; the kernel
//! streams are from xz 5.8.4 (`--format=lzma`) and gzip 1.14.
//!
//! ```text
//! trx -o v1.trx -f loader.bin -f kernel.lzma -f rootfs.bin
//! trx -o v1_align.trx -f loader.bin -a 1024 -f kernel.gz -b 0x3000 -f rootfs.bin
//! trx -o v1_fsmark.trx -f kernel.lzma -a 1024 -f rootfs.bin -a 0x1000 -F jffsmark.bin
//! trx -o v1_single.trx -f rootfs.bin
//! trx -2 -o v2.trx -f loader.bin -f kernel.lzma -f rootfs.bin -f binhdr.bin
//! otrx create otrx.trx -f kernel.lzma -a 0x100 -f rootfs.bin -A loader.bin
//! ```
//!
//! `trx_v1_trailer.trx` is `v1.trx` with 14 unrelated bytes appended.
//! `trx_in_*` are the inputs the partitions are compared with. Nothing is
//! hand-built except the damaged copies made inside the tests.
//!
//! Decoding the LZMA / gzip kernel partitions needs the `lzma` / `gzip`
//! features; those assertions are gated on them.

#![cfg(feature = "trx")]

use fstool::block::MemoryBackend;
use fstool::fs::trx::{self, Options, Trx};
use fstool::fs::{EntryKind, Filesystem};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const LOADER: &[u8] = include_bytes!("trx_in_loader.bin");
const KERNEL: &[u8] = include_bytes!("trx_in_kernel.bin");
const ROOTFS: &[u8] = include_bytes!("trx_in_rootfs.bin");
const BINHDR: &[u8] = include_bytes!("trx_in_binhdr.bin");

const V1: &[u8] = include_bytes!("trx_v1.trx");
const V1_ALIGN: &[u8] = include_bytes!("trx_v1_align.trx");
const V1_FSMARK: &[u8] = include_bytes!("trx_v1_fsmark.trx");
const V1_SINGLE: &[u8] = include_bytes!("trx_v1_single.trx");
const V1_TRAILER: &[u8] = include_bytes!("trx_v1_trailer.trx");
const V2: &[u8] = include_bytes!("trx_v2.trx");
const OTRX: &[u8] = include_bytes!("trx_otrx.trx");

fn open(bytes: &[u8]) -> (Trx, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
    assert!(trx::probe(&mut dev).unwrap());
    (Trx::open(&mut dev).unwrap(), dev)
}

fn raw_opts() -> Options {
    Options {
        decode: false,
        ..Options::default()
    }
}

fn contents(fs: &mut Trx, dev: &mut MemoryBackend, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, name)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn raw(fs: &Trx, dev: &mut MemoryBackend, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_raw(dev, name)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// `stored` is `input` followed only by zero padding.
fn assert_padded(stored: &[u8], input: &[u8]) {
    assert!(stored.len() >= input.len());
    assert_eq!(&stored[..input.len()], input);
    assert!(stored[input.len()..].iter().all(|&b| b == 0));
}

fn names(fs: &mut Trx, dev: &mut MemoryBackend) -> Vec<String> {
    fs.list_path(dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect()
}

/// The kernel partition: decoded when its codec is built in, stored
/// otherwise.
fn assert_kernel(fs: &mut Trx, dev: &mut MemoryBackend, name: &str, codec_enabled: bool) {
    let got = contents(fs, dev, name);
    if codec_enabled {
        assert_eq!(got, KERNEL);
        let attrs = fs.getattr(dev, Path::new(name)).unwrap();
        assert_eq!(attrs.size, KERNEL.len() as u64);
    } else {
        assert_eq!(got, raw(fs, dev, name));
    }
}

#[test]
fn reader_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<Trx>();
}

#[test]
fn probe_rejects_foreign_data() {
    let mut v3 = V1.to_vec();
    v3[14] = 3;
    let mut tiny_len = V1.to_vec();
    tiny_len[4..8].copy_from_slice(&8u32.to_le_bytes());
    for bytes in [
        &b""[..],
        b"HDR0",
        &[0u8; 512],
        b"HDR1 and then some more bytes..",
        &v3,
        &tiny_len,
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
        assert!(!trx::probe(&mut dev).unwrap());
        assert!(Trx::open(&mut dev).is_err());
    }
}

#[test]
fn v1_three_partitions() {
    let (mut fs, mut dev) = open(V1);
    let h = fs.header().clone();
    assert_eq!(h.version, 1);
    assert_eq!(h.flags, 0);
    assert_eq!(h.size(), 28);
    assert_eq!(h.len as usize, V1.len());
    assert_eq!(h.offsets.len(), 3);
    assert_eq!(h.offsets[0], 28);
    assert_eq!(h.offsets[1] as usize, 28 + LOADER.len());
    assert_eq!(fs.trailing(), 0);
    fs.verify(&mut dev).unwrap();

    let parts = fs.partitions().to_vec();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].len, LOADER.len() as u64);
    assert_eq!(parts[2].offset + parts[2].len, V1.len() as u64);

    assert_eq!(names(&mut fs, &mut dev), ["part0", "part1", "part2"]);
    assert_eq!(contents(&mut fs, &mut dev, "part0"), LOADER);
    assert_eq!(contents(&mut fs, &mut dev, "/part0"), LOADER);
    assert_padded(&contents(&mut fs, &mut dev, "part2"), ROOTFS);
    assert_eq!(raw(&fs, &mut dev, "part0"), LOADER);
    // The kernel is an LZMA-alone stream.
    let stored = raw(&fs, &mut dev, "part1");
    assert!(stored.starts_with(b"\x5d\x00\x00"));
    assert_eq!(
        fs.compression(&mut dev, "part1").unwrap(),
        Some(fstool::compression::Algo::Lzma)
    );
    assert_eq!(fs.compression(&mut dev, "part0").unwrap(), None);
    assert_eq!(fs.compression(&mut dev, "part2").unwrap(), None);
    assert_kernel(&mut fs, &mut dev, "part1", cfg!(feature = "lzma"));

    // Through the Filesystem trait.
    let list = fs.list(&mut dev, Path::new("/")).unwrap();
    assert!(list.iter().all(|e| e.kind == EntryKind::Regular));
    assert_eq!(list[0].size, LOADER.len() as u64);
    let attrs = fs.getattr(&mut dev, Path::new("/part0")).unwrap();
    assert_eq!(
        (attrs.kind, attrs.mode, attrs.nlink),
        (EntryKind::Regular, 0o444, 1)
    );
    assert_eq!(attrs.inode, list[0].inode);
    let root = fs.getattr(&mut dev, Path::new("/")).unwrap();
    assert_eq!(root.kind, EntryKind::Dir);
    assert_eq!(fs.statfs(&mut dev).unwrap().inodes, 4);
    assert!(fs.getattr(&mut dev, Path::new("/part3")).is_err());
    assert!(fs.getattr(&mut dev, Path::new("/part0/x")).is_err());
    assert!(fs.list(&mut dev, Path::new("/part0")).is_err());
    assert!(Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/part0")).is_err());
    assert!(matches!(
        fs.remove(&mut dev, Path::new("/part0")),
        Err(fstool::Error::Immutable { .. })
    ));

    // Seeking.
    let mut r = fs.open_file_reader(&mut dev, "part0").unwrap();
    r.seek(SeekFrom::End(-7)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, &LOADER[LOADER.len() - 7..]);
    r.seek(SeekFrom::Start(300)).unwrap();
    let mut mid = [0u8; 40];
    r.read_exact(&mut mid).unwrap();
    assert_eq!(mid, LOADER[300..340]);
    assert!(r.seek(SeekFrom::Current(-10_000)).is_err());
}

#[test]
fn decoding_can_be_turned_off() {
    let mut dev = MemoryBackend::from_bytes(V1.to_vec());
    let mut fs = Trx::open_with(&mut dev, raw_opts()).unwrap();
    let stored = raw(&fs, &mut dev, "part1");
    assert_eq!(contents(&mut fs, &mut dev, "part1"), stored);
    let list = fs.list_path(&mut dev, "/").unwrap();
    assert_eq!(list[1].size, stored.len() as u64);
}

#[test]
fn v1_aligned_partitions() {
    let (mut fs, mut dev) = open(V1_ALIGN);
    let h = fs.header().clone();
    assert_eq!(h.offsets, [28, 0x400, 0x3000]);
    assert_eq!(h.len, 0x4000);
    assert_eq!(names(&mut fs, &mut dev), ["part0", "part1", "part2"]);
    // Alignment padding belongs to the partition before it.
    let loader = contents(&mut fs, &mut dev, "part0");
    assert_eq!(loader.len(), 0x400 - 28);
    assert_padded(&loader, LOADER);
    assert_padded(&contents(&mut fs, &mut dev, "part2"), ROOTFS);
    let stored = raw(&fs, &mut dev, "part1");
    assert_eq!(stored.len(), 0x3000 - 0x400);
    assert!(stored.starts_with(b"\x1f\x8b"));
    // A gzip stream followed by zero padding still decodes.
    assert_kernel(&mut fs, &mut dev, "part1", cfg!(feature = "gzip"));
}

#[test]
fn v1_single_partition() {
    let (mut fs, mut dev) = open(V1_SINGLE);
    assert_eq!(fs.header().offsets, [28, 0, 0]);
    assert_eq!(names(&mut fs, &mut dev), ["part0"]);
    assert_padded(&contents(&mut fs, &mut dev, "part0"), ROOTFS);
}

#[test]
fn data_after_the_image_is_tolerated() {
    // `-F`: the header length stops at the filesystem mark.
    let (mut fs, mut dev) = open(V1_FSMARK);
    assert_eq!(fs.header().len, 0x2000);
    assert_eq!(fs.trailing(), 0x1000);
    assert_eq!(names(&mut fs, &mut dev), ["part0", "part1"]);
    assert_padded(&contents(&mut fs, &mut dev, "part1"), ROOTFS);
    assert_eq!(fs.partitions()[1].offset + fs.partitions()[1].len, 0x2000);
    assert_kernel(&mut fs, &mut dev, "part0", cfg!(feature = "lzma"));
    assert_eq!(&V1_FSMARK[0x2000..0x2004], b"\xde\xad\xc0\xde");

    // Unrelated bytes appended to a complete image.
    let (mut fs, mut dev) = open(V1_TRAILER);
    assert_eq!(fs.trailing(), 14);
    assert_eq!(contents(&mut fs, &mut dev, "part0"), LOADER);
    assert_padded(&contents(&mut fs, &mut dev, "part2"), ROOTFS);
    assert_eq!(
        fs.partitions()[2].offset + fs.partitions()[2].len,
        V1.len() as u64
    );
}

#[test]
fn v2_four_partitions() {
    let (mut fs, mut dev) = open(V2);
    let h = fs.header().clone();
    assert_eq!(h.version, 2);
    assert_eq!(h.size(), 32);
    assert_eq!(h.offsets.len(), 4);
    assert_eq!(h.offsets[0], 32);
    // The builder checksums the image with the bin-header flags forced to
    // ff; the stored bytes keep their real value.
    fs.verify(&mut dev).unwrap();
    assert_eq!(
        names(&mut fs, &mut dev),
        ["part0", "part1", "part2", "part3"]
    );
    assert_eq!(contents(&mut fs, &mut dev, "part0"), LOADER);
    assert_padded(&contents(&mut fs, &mut dev, "part2"), ROOTFS);
    let bin = contents(&mut fs, &mut dev, "part3");
    assert_padded(&bin, BINHDR);
    assert_eq!(&bin[22..30], &BINHDR[22..30]);
    assert_kernel(&mut fs, &mut dev, "part1", cfg!(feature = "lzma"));

    // Damage inside the masked span is invisible to the CRC, as in CFE;
    // damage right after it is not.
    let off = h.offsets[3] as usize;
    let mut masked = V2.to_vec();
    masked[off + 25] ^= 0x55;
    let mut dev = MemoryBackend::from_bytes(masked);
    Trx::open(&mut dev).unwrap().verify(&mut dev).unwrap();
    let mut bad = V2.to_vec();
    bad[off + 30] ^= 0x55;
    let mut dev = MemoryBackend::from_bytes(bad);
    assert!(Trx::open(&mut dev).unwrap().verify(&mut dev).is_err());
}

#[test]
fn otrx_image() {
    let (mut fs, mut dev) = open(OTRX);
    let h = fs.header().clone();
    assert_eq!(h.version, 1);
    assert_eq!(h.offsets, [28, 0x500, 0]);
    fs.verify(&mut dev).unwrap();
    assert_eq!(names(&mut fs, &mut dev), ["part0", "part1"]);
    // `-A` appended the loader to the rootfs partition; otrx pads every
    // input file to four bytes.
    let mut joined = ROOTFS.to_vec();
    joined.resize(ROOTFS.len().div_ceil(4) * 4, 0);
    joined.extend_from_slice(LOADER);
    assert_padded(&contents(&mut fs, &mut dev, "part1"), &joined);
    assert_kernel(&mut fs, &mut dev, "part0", cfg!(feature = "lzma"));
}

#[test]
fn crc_enforcement() {
    let lenient = Options {
        lenient: true,
        ..Options::default()
    };
    for pos in [12usize, 28, 500, V1.len() - 1] {
        let mut bad = V1.to_vec();
        bad[pos] ^= if pos == 12 { 0x02 } else { 0x40 };
        let mut dev = MemoryBackend::from_bytes(bad.clone());
        // Opens (the header is intact), every partition refuses to open.
        let mut fs = Trx::open(&mut dev).unwrap();
        let err = fs.verify(&mut dev).unwrap_err();
        assert!(err.to_string().contains("CRC mismatch"), "{err}");
        let list = fs.list_path(&mut dev, "/").unwrap();
        assert_eq!(list.len(), 3);
        assert!(list.iter().all(|e| e.size == 0));
        assert!(fs.open_file_reader(&mut dev, "part0").is_err());
        assert!(fs.getattr(&mut dev, Path::new("/part2")).is_err());
        // The raw view and lenient mode still serve the bytes.
        assert_eq!(raw(&fs, &mut dev, "part0"), &bad[28..28 + LOADER.len()]);
        let mut fs = Trx::open_with(&mut dev, lenient.clone()).unwrap();
        assert_eq!(
            contents(&mut fs, &mut dev, "part0"),
            &bad[28..28 + LOADER.len()]
        );
        assert!(fs.verify(&mut dev).is_err());
    }
    // A wrong stored CRC.
    let mut bad = V1.to_vec();
    bad[9] ^= 1;
    let mut dev = MemoryBackend::from_bytes(bad);
    let mut fs = Trx::open(&mut dev).unwrap();
    assert!(fs.open_file_reader(&mut dev, "part1").is_err());
    // Bytes after `len` are not covered.
    let mut tail = V1_TRAILER.to_vec();
    let n = tail.len();
    tail[n - 1] ^= 0xff;
    let mut dev = MemoryBackend::from_bytes(tail);
    Trx::open(&mut dev).unwrap().verify(&mut dev).unwrap();
}

#[test]
fn length_and_offsets_are_validated() {
    // Image cut short of its declared length.
    let mut dev = MemoryBackend::from_bytes(V1[..V1.len() - 1].to_vec());
    assert!(trx::probe(&mut dev).unwrap());
    assert!(Trx::open(&mut dev).is_err());
    // Offsets inside the header or past the image.
    for (slot, value) in [(0usize, 4u32), (1, 0x2001), (2, 0xffff_fff0), (0, 27)] {
        let mut bad = V1.to_vec();
        bad[16 + slot * 4..20 + slot * 4].copy_from_slice(&value.to_le_bytes());
        let mut dev = MemoryBackend::from_bytes(bad);
        assert!(Trx::open(&mut dev).is_err(), "slot {slot} = {value:#x}");
    }
    // Out-of-order offsets still give disjoint, in-bounds partitions.
    let mut odd = V1.to_vec();
    odd[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
    let mut dev = MemoryBackend::from_bytes(odd);
    let fs = Trx::open_with(
        &mut dev,
        Options {
            lenient: true,
            ..Options::default()
        },
    )
    .unwrap();
    let parts = fs.partitions();
    assert_eq!(parts[0].offset + parts[0].len, 0x2000);
    assert_eq!(parts[2].offset + parts[2].len, 0x1000);
}

fn exercise(bytes: Vec<u8>) {
    for (lenient, decode) in [(false, true), (true, true), (true, false)] {
        let mut dev = MemoryBackend::from_bytes(bytes.clone());
        let _ = trx::probe(&mut dev);
        let opts = Options {
            lenient,
            decode,
            max_decoded_size: 1 << 22,
        };
        let Ok(mut fs) = Trx::open_with(&mut dev, opts) else {
            continue;
        };
        let _ = fs.verify(&mut dev);
        let _ = fs.list_path(&mut dev, "/");
        for part in fs.partitions().to_vec() {
            assert!(part.offset + part.len <= bytes.len() as u64);
            let _ = fs.getattr(&mut dev, Path::new(&part.name));
            let _ = fs.compression(&mut dev, &part.name);
            if let Ok(mut r) = fs.open_file_reader(&mut dev, &part.name) {
                let mut sink = Vec::new();
                let _ = r.read_to_end(&mut sink);
                assert!(sink.len() <= 1 << 22);
            }
            let mut sink = Vec::new();
            fs.open_raw(&mut dev, &part.name)
                .unwrap()
                .read_to_end(&mut sink)
                .unwrap();
            assert_eq!(sink.len() as u64, part.len);
        }
    }
}

#[test]
fn truncated_images_never_panic() {
    for img in [V1, V2, OTRX, V1_FSMARK] {
        let mut cuts: Vec<usize> = (0..64).collect();
        cuts.extend((64..img.len()).step_by(211));
        for cut in cuts {
            exercise(img[..cut].to_vec());
            // The same cut with the length field adjusted to match, so the
            // partition table is what gets exercised.
            if cut >= 32 {
                let mut short = img[..cut].to_vec();
                short[4..8].copy_from_slice(&(cut as u32).to_le_bytes());
                exercise(short);
            }
        }
    }
}

#[test]
fn corrupted_images_never_panic() {
    for img in [V1, V2, V1_ALIGN] {
        // Header bytes, and the start of each partition (stream headers).
        let mut spots: Vec<usize> = (0..40).collect();
        for slot in 0..4 {
            let off = u32::from_le_bytes(img[16 + slot * 4..20 + slot * 4].try_into().unwrap());
            if off != 0 && (off as usize) + 24 < img.len() {
                spots.extend(off as usize..off as usize + 24);
            }
        }
        for pos in spots {
            for flip in [0x01u8, 0x10, 0x80, 0xff] {
                let mut bad = img.to_vec();
                bad[pos] ^= flip;
                exercise(bad);
            }
        }
        for pos in (4..32).step_by(4) {
            for word in [
                0u32,
                1,
                27,
                28,
                32,
                0x1fff,
                0x2000,
                0x2001,
                0x7fff_ffff,
                0xffff_ffff,
            ] {
                let mut bad = img.to_vec();
                bad[pos..pos + 4].copy_from_slice(&word.to_le_bytes());
                exercise(bad);
            }
        }
    }
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = fstool::block::MemoryBackend::from_bytes(include_bytes!("trx_v1.trx").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Trx);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "trx");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
