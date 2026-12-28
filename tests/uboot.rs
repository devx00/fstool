//! U-Boot legacy image and FIT reader tests.
//!
//! Every fixture is the output of the reference tools, run on the host as
//! plain-file generators by `tests/uboot_mkfixtures.sh`:
//!
//! - mkimage (U-Boot tools) 2026.10, dtc 1.8.1, OpenSSL 4.1.1
//! - gzip 1.14, bzip2 1.0.8, xz 5.8.4 (`--format=lzma`), lzop 1.04,
//!   lz4 1.10.0, zstd 1.5.7
//!
//! ```text
//! mkimage -A arm -O linux -T kernel -C <comp> -a 0x80008000 -e 0x80008040 \
//!         -n "fstool <comp>" -d kernel.<ext> uboot_legacy_<comp>.img
//! mkimage -A arm64 -O linux -T multi -C none -d kernel.bin:ramdisk.bin:board.dtb ...
//! mkimage -A mips -O linux -T script -C none -d script.txt ...
//! mkimage [-E [-p 0x800]] -f hashes.its uboot_fit_{hashes,external,extpos}.itb
//! dtc -I dtb -O dtb -V {1,2,3,16} uboot_fit_hashes.itb     -> uboot_fit_v*.itb
//! mkimage -f comp.its uboot_fit_comp.itb
//! mkimage [-E] -k keys -K ctrl.dtb -r -f sig_<n>.its uboot_fit_sig_<n>.itb
//! mkimage [-E] -k keys [-K cctrl.dtb] -f cipher.its uboot_fit_cipher[_ext].itb
//! ```
//!
//! `uboot_in_*` are the inputs the components are compared with,
//! `uboot_ctrl.dtb` / `uboot_cipher_ctrl.dtb` the control device trees
//! mkimage wrote the keys into. Nothing here is hand-built except the
//! deliberately damaged copies made inside the tests.
//!
//! Codec-dependent tests are gated on the codec features (`gzip`, `bzip2`,
//! `lzma`, `lzo`, `lz4`, `zstd`); signature tests on `uboot-sig`.

#![cfg(feature = "uboot")]

use fstool::block::MemoryBackend;
use fstool::fs::uboot::{self, CipherKey, Compression, Container, ControlKeys, Options, Uboot};
use fstool::fs::{EntryKind, Filesystem};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const KERNEL: &[u8] = include_bytes!("uboot_in_kernel.bin");
const RAMDISK: &[u8] = include_bytes!("uboot_in_ramdisk.bin");
const SCRIPT: &[u8] = include_bytes!("uboot_in_script.txt");
const BOARD: &[u8] = include_bytes!("uboot_in_board.dtb");
const OVERLAY: &[u8] = include_bytes!("uboot_in_overlay.dtbo");

const LEGACY_NONE: &[u8] = include_bytes!("uboot_legacy_none.img");
const LEGACY_GZIP: &[u8] = include_bytes!("uboot_legacy_gzip.img");
const LEGACY_MULTI: &[u8] = include_bytes!("uboot_legacy_multi.img");
const LEGACY_SCRIPT: &[u8] = include_bytes!("uboot_legacy_script.img");
const LEGACY_CONCAT: &[u8] = include_bytes!("uboot_legacy_concat.img");
const FIT_HASHES: &[u8] = include_bytes!("uboot_fit_hashes.itb");
const FIT_EXTERNAL: &[u8] = include_bytes!("uboot_fit_external.itb");
const FIT_EXTPOS: &[u8] = include_bytes!("uboot_fit_extpos.itb");
const FIT_COMP: &[u8] = include_bytes!("uboot_fit_comp.itb");
const FIT_CIPHER: &[u8] = include_bytes!("uboot_fit_cipher.itb");
const FIT_CIPHER_EXT: &[u8] = include_bytes!("uboot_fit_cipher_ext.itb");
const CIPHER_CTRL: &[u8] = include_bytes!("uboot_cipher_ctrl.dtb");

/// `SOURCE_DATE_EPOCH` the fixtures were built with.
const EPOCH: u32 = 1_700_000_000;

fn open_with(bytes: &[u8], opts: Options) -> (Uboot, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
    assert!(uboot::probe(&mut dev).unwrap());
    (Uboot::open_with(&mut dev, opts).unwrap(), dev)
}

fn open(bytes: &[u8]) -> (Uboot, MemoryBackend) {
    open_with(bytes, Options::default())
}

fn names(fs: &mut Uboot, dev: &mut MemoryBackend) -> Vec<String> {
    fs.list_path(dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect()
}

fn try_contents(fs: &mut Uboot, dev: &mut MemoryBackend, name: &str) -> fstool::Result<Vec<u8>> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, name)?
        .read_to_end(&mut out)
        .map_err(fstool::Error::from)?;
    Ok(out)
}

fn contents(fs: &mut Uboot, dev: &mut MemoryBackend, name: &str) -> Vec<u8> {
    try_contents(fs, dev, name).unwrap()
}

fn raw(fs: &Uboot, dev: &mut MemoryBackend, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_raw(dev, name)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// Position of `needle` in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .expect("pattern present in fixture")
}

/// Position of a device tree property value: `needle` preceded by an
/// `FDT_PROP` token carrying its length.
fn find_prop_value(hay: &[u8], needle: &[u8]) -> usize {
    let mut head = 3u32.to_be_bytes().to_vec();
    head.extend_from_slice(&(needle.len() as u32).to_be_bytes());
    (12..hay.len() - needle.len())
        .find(|&i| hay[i..].starts_with(needle) && hay[i - 12..i - 4] == head[..])
        .expect("property present in fixture")
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                crc >> 1 ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Recompute the header CRC of the legacy image at `at`.
fn fix_header_crc(img: &mut [u8], at: usize) {
    img[at + 4..at + 8].fill(0);
    let crc = crc32(&img[at..at + 64]);
    img[at + 4..at + 8].copy_from_slice(&crc.to_be_bytes());
}

#[test]
fn reader_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<Uboot>();
}

#[test]
fn probe_rejects_foreign_data() {
    for bytes in [
        &b""[..],
        b"\x27\x05",
        &[0u8; 4096],
        b"\x27\x05\x19\x56 not a real header, far too short",
        // A plain device tree is not a FIT.
        BOARD,
        CIPHER_CTRL,
    ] {
        let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
        assert!(!uboot::probe(&mut dev).unwrap());
        assert!(Uboot::open(&mut dev).is_err());
    }
}

#[test]
fn legacy_uncompressed_kernel() {
    let (mut fs, mut dev) = open(LEGACY_NONE);
    let Container::Legacy(l) = &fs.containers()[0] else {
        panic!("expected a legacy image");
    };
    assert_eq!(l.name, "fstool none");
    assert_eq!(
        (l.os_name(), l.arch_name(), l.type_name()),
        ("linux", "arm", "kernel")
    );
    assert_eq!(l.compression_kind(), Compression::None);
    assert_eq!((l.load, l.entry), (0x8000_8000, 0x8000_8040));
    assert_eq!(l.time, EPOCH);
    assert_eq!(l.size as usize, KERNEL.len());
    assert_eq!(l.data_crc, crc32(KERNEL));
    assert!(!l.is_multi() && !l.is_script());

    assert_eq!(names(&mut fs, &mut dev), ["image-0"]);
    assert_eq!(contents(&mut fs, &mut dev, "image-0"), KERNEL);
    assert_eq!(contents(&mut fs, &mut dev, "/image-0"), KERNEL);
    assert_eq!(raw(&fs, &mut dev, "image-0"), KERNEL);
    assert_eq!(fs.trailing().len, 0);

    // Through the Filesystem trait.
    let list = fs.list(&mut dev, Path::new("/")).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].kind, EntryKind::Regular);
    assert_eq!(list[0].size, KERNEL.len() as u64);
    let attrs = fs.getattr(&mut dev, Path::new("/image-0")).unwrap();
    assert_eq!(attrs.kind, EntryKind::Regular);
    assert_eq!(attrs.size, KERNEL.len() as u64);
    assert_eq!(attrs.mode, 0o444);
    assert_eq!(attrs.mtime, EPOCH);
    assert_eq!(attrs.nlink, 1);
    assert_eq!(attrs.inode, list[0].inode);
    let root = fs.getattr(&mut dev, Path::new("/")).unwrap();
    assert_eq!(root.kind, EntryKind::Dir);
    assert_ne!(root.inode, attrs.inode);
    let stat = fs.statfs(&mut dev).unwrap();
    assert_eq!(stat.blocks_free, 0);
    assert_eq!(stat.inodes, 2);
    assert!(Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/image-0")).is_err());
    assert!(fs.getattr(&mut dev, Path::new("/nope")).is_err());
    assert!(fs.getattr(&mut dev, Path::new("/image-0/x")).is_err());
    assert!(fs.list(&mut dev, Path::new("/image-0")).is_err());
    assert!(matches!(
        fs.remove(&mut dev, Path::new("/image-0")),
        Err(fstool::Error::Immutable { .. })
    ));

    // Seeking.
    let mut r = fs.open_file_reader(&mut dev, "image-0").unwrap();
    r.seek(SeekFrom::End(-10)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, &KERNEL[KERNEL.len() - 10..]);
    r.seek(SeekFrom::Start(100)).unwrap();
    let mut mid = [0u8; 50];
    r.read_exact(&mut mid).unwrap();
    assert_eq!(mid, KERNEL[100..150]);
    assert!(r.seek(SeekFrom::Current(-1000)).is_err());
    r.seek(SeekFrom::Start(1 << 40)).unwrap();
    assert_eq!(r.read(&mut mid).unwrap(), 0);
}

/// One legacy image per compression: the file is the decompressed kernel,
/// the raw view the stored stream.
#[cfg(any(
    feature = "gzip",
    feature = "bzip2",
    feature = "lzma",
    feature = "lzo",
    feature = "lz4",
    feature = "zstd"
))]
fn legacy_compressed(img: &[u8], comp: Compression, magic: &[u8]) {
    let (mut fs, mut dev) = open(img);
    let l = fs.legacy().unwrap().clone();
    assert_eq!(l.compression_kind(), comp);
    assert_eq!(l.name, format!("fstool {}", comp.name()));
    let list = fs.list_path(&mut dev, "").unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].size, KERNEL.len() as u64);
    assert_eq!(contents(&mut fs, &mut dev, "image-0"), KERNEL);
    let stored = raw(&fs, &mut dev, "image-0");
    assert_eq!(stored.len(), l.size as usize);
    assert!(stored.starts_with(magic));
    assert_ne!(stored, KERNEL);
    // Seek inside a decoded component.
    let mut r = fs.open_file_reader(&mut dev, "image-0").unwrap();
    r.seek(SeekFrom::Start(4000)).unwrap();
    let mut rest = Vec::new();
    r.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, &KERNEL[4000..]);
}

#[cfg(feature = "gzip")]
#[test]
fn legacy_gzip() {
    legacy_compressed(LEGACY_GZIP, Compression::Gzip, b"\x1f\x8b");
}

#[cfg(feature = "bzip2")]
#[test]
fn legacy_bzip2() {
    let img = include_bytes!("uboot_legacy_bzip2.img");
    legacy_compressed(img, Compression::Bzip2, b"BZh");
}

#[cfg(feature = "lzma")]
#[test]
fn legacy_lzma() {
    let img = include_bytes!("uboot_legacy_lzma.img");
    legacy_compressed(img, Compression::Lzma, b"\x5d\x00\x00");
}

#[cfg(feature = "lzo")]
#[test]
fn legacy_lzo() {
    let img = include_bytes!("uboot_legacy_lzo.img");
    legacy_compressed(img, Compression::Lzo, b"\x89LZO\x00\r\n\x1a\n");
}

#[cfg(feature = "lz4")]
#[test]
fn legacy_lz4() {
    let img = include_bytes!("uboot_legacy_lz4.img");
    legacy_compressed(img, Compression::Lz4, b"\x04\x22\x4d\x18");
    // `lz4 -l`, the frame the Linux kernel build uses.
    let img = include_bytes!("uboot_legacy_lz4legacy.img");
    legacy_compressed(img, Compression::Lz4, b"\x02\x21\x4c\x18");
}

#[cfg(feature = "zstd")]
#[test]
fn legacy_zstd() {
    let img = include_bytes!("uboot_legacy_zstd.img");
    legacy_compressed(img, Compression::Zstd, b"\x28\xb5\x2f\xfd");
}

#[test]
fn compressed_component_reports_a_disabled_or_working_codec() {
    // Whatever the feature set, a compressed image opens and lists; reading
    // either works or names the missing codec.
    let (mut fs, mut dev) = open(LEGACY_GZIP);
    assert_eq!(names(&mut fs, &mut dev), ["image-0"]);
    match try_contents(&mut fs, &mut dev, "image-0") {
        Ok(data) => assert_eq!(data, KERNEL),
        Err(fstool::Error::Unsupported(msg)) => assert!(msg.contains("gzip"), "{msg}"),
        Err(e) => panic!("unexpected error {e}"),
    }
}

#[test]
fn legacy_multi_file() {
    let (mut fs, mut dev) = open(LEGACY_MULTI);
    let l = fs.legacy().unwrap().clone();
    assert!(l.is_multi());
    assert_eq!((l.arch_name(), l.type_name()), ("arm64", "multi"));
    assert_eq!(l.parts.len(), 3);
    assert_eq!(
        names(&mut fs, &mut dev),
        ["image-0.0", "image-0.1", "image-0.2"]
    );
    assert_eq!(contents(&mut fs, &mut dev, "image-0.0"), KERNEL);
    assert_eq!(contents(&mut fs, &mut dev, "image-0.1"), RAMDISK);
    assert_eq!(contents(&mut fs, &mut dev, "image-0.2"), BOARD);
    assert_eq!(raw(&fs, &mut dev, "image-0.1"), RAMDISK);
    let sizes: Vec<u64> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .iter()
        .map(|e| e.size)
        .collect();
    assert_eq!(
        sizes,
        [
            KERNEL.len() as u64,
            RAMDISK.len() as u64,
            BOARD.len() as u64
        ]
    );
    // The data CRC covers all parts: damage in the last one fails the first.
    let mut bad = LEGACY_MULTI.to_vec();
    let n = bad.len();
    bad[n - 5] ^= 0x40;
    let mut dev = MemoryBackend::from_bytes(bad);
    let mut fs = Uboot::open(&mut dev).unwrap();
    assert!(try_contents(&mut fs, &mut dev, "image-0.0").is_err());
}

#[test]
fn legacy_script() {
    let (mut fs, mut dev) = open(LEGACY_SCRIPT);
    let l = fs.legacy().unwrap().clone();
    assert!(l.is_script());
    assert_eq!((l.arch_name(), l.type_name()), ("mips", "script"));
    assert_eq!(names(&mut fs, &mut dev), ["image-0"]);
    assert_eq!(contents(&mut fs, &mut dev, "image-0"), SCRIPT);
    // The data area still starts with the length table.
    assert_eq!(l.data().len, SCRIPT.len() as u64 + 8);
}

/// Five back-to-back images, one per remaining type mkimage writes with a
/// legacy header.
#[test]
fn legacy_image_types() {
    let (mut fs, mut dev) = open(include_bytes!("uboot_legacy_types.img"));
    let types: Vec<(u8, &str, String)> = fs
        .containers()
        .iter()
        .map(|c| match c {
            Container::Legacy(l) => (l.image_type, l.type_name(), l.name.clone()),
            Container::Fit(_) => panic!("expected legacy images"),
        })
        .collect();
    let expect = [
        (1, "standalone"),
        (5, "firmware"),
        (7, "filesystem"),
        (8, "flat_dt"),
        (14, "kernel_noload"),
    ];
    assert_eq!(types.len(), expect.len());
    for (got, (id, name)) in types.iter().zip(expect) {
        assert_eq!((got.0, got.1), (id, name));
        assert!(got.2.starts_with("fstool "));
    }
    let l = fs.legacy().unwrap();
    assert_eq!((l.os_name(), l.arch_name()), ("u-boot", "riscv"));
    assert_eq!((l.load, l.entry), (0x1000, 0x1000));
    let names = names(&mut fs, &mut dev);
    assert_eq!(
        names,
        ["image-0", "image-1", "image-2", "image-3", "image-4"]
    );
    for name in names {
        assert_eq!(contents(&mut fs, &mut dev, &name), SCRIPT);
    }
    assert_eq!(fs.trailing().len, 0);
}

#[test]
fn concatenated_images_and_trailing_data() {
    let (mut fs, mut dev) = open(LEGACY_CONCAT);
    assert_eq!(fs.containers().len(), 2);
    let Container::Legacy(second) = &fs.containers()[1] else {
        panic!("expected a legacy image");
    };
    assert_eq!(second.offset, LEGACY_GZIP.len() as u64 + 7);
    assert_eq!(
        (second.arch_name(), second.type_name()),
        ("powerpc", "ramdisk")
    );
    assert_eq!(second.name, "fstool ramdisk");
    assert_eq!(names(&mut fs, &mut dev), ["image-0", "image-1"]);
    assert_eq!(contents(&mut fs, &mut dev, "image-1"), RAMDISK);
    assert_eq!(raw(&fs, &mut dev, "image-0"), &LEGACY_GZIP[64..]);
    let trailing = fs.trailing();
    assert_eq!(trailing.len, 7);
    assert_eq!(
        &LEGACY_CONCAT[trailing.offset as usize..],
        b"TRAILER".as_slice()
    );
    #[cfg(feature = "gzip")]
    assert_eq!(contents(&mut fs, &mut dev, "image-0"), KERNEL);

    // A second header with a bad CRC is trailing data, not an error.
    let mut bad = LEGACY_CONCAT.to_vec();
    bad[LEGACY_GZIP.len() + 7 + 40] ^= 1;
    let mut dev = MemoryBackend::from_bytes(bad);
    let fs = Uboot::open(&mut dev).unwrap();
    assert_eq!(fs.containers().len(), 1);
    assert_eq!(fs.trailing().offset, LEGACY_GZIP.len() as u64);
}

#[test]
fn legacy_crc_enforcement() {
    // Header damage: refused at open, even leniently.
    let mut bad = LEGACY_NONE.to_vec();
    bad[20] ^= 0x01;
    let mut dev = MemoryBackend::from_bytes(bad);
    assert!(!uboot::probe(&mut dev).unwrap());
    assert!(Uboot::open(&mut dev).is_err());
    let lenient = Options {
        lenient: true,
        ..Options::default()
    };
    assert!(Uboot::open_with(&mut dev, lenient.clone()).is_err());

    // Data damage: opens and lists, the component refuses to open.
    let mut bad = LEGACY_NONE.to_vec();
    bad[64 + 1234] ^= 0x80;
    let mut dev = MemoryBackend::from_bytes(bad.clone());
    let mut fs = Uboot::open(&mut dev).unwrap();
    let list = fs.list_path(&mut dev, "/").unwrap();
    assert_eq!((list[0].name.as_str(), list[0].size), ("image-0", 0));
    let err = try_contents(&mut fs, &mut dev, "image-0").unwrap_err();
    assert!(err.to_string().contains("data CRC mismatch"), "{err}");
    assert!(fs.getattr(&mut dev, Path::new("/image-0")).is_err());
    assert!(fs.verify(&mut dev, "image-0").is_err());
    // The raw view never verifies.
    assert_eq!(raw(&fs, &mut dev, "image-0"), &bad[64..]);

    // Lenient: the damaged payload is served; verify() still reports it.
    let mut fs = Uboot::open_with(&mut dev, lenient).unwrap();
    assert_eq!(contents(&mut fs, &mut dev, "image-0"), &bad[64..]);
    assert!(fs.verify(&mut dev, "image-0").is_err());

    // Data cut short.
    let mut dev = MemoryBackend::from_bytes(LEGACY_NONE[..LEGACY_NONE.len() - 1].to_vec());
    assert!(Uboot::open(&mut dev).is_err());
}

fn check_hashes_fit(bytes: &[u8], external: bool) {
    let (mut fs, mut dev) = open(bytes);
    let fit = fs.fit().unwrap().clone();
    assert_eq!(fit.description.as_deref(), Some("fstool hash fixture"));
    assert_eq!(fit.timestamp, Some(EPOCH));
    let image_names: Vec<&str> = fit.images.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        image_names,
        ["kernel", "fdt-1", "fdto-1", "ramdisk", "script"]
    );

    let kernel = &fit.images[0];
    assert_eq!(kernel.description.as_deref(), Some("kernel"));
    assert_eq!(kernel.image_type.as_deref(), Some("kernel"));
    assert_eq!(kernel.arch.as_deref(), Some("arm"));
    assert_eq!(kernel.os.as_deref(), Some("linux"));
    assert_eq!(kernel.compression.as_deref(), Some("gzip"));
    assert_eq!(kernel.load, Some(0x8000_8000));
    assert_eq!(kernel.entry, Some(0x8000_8040));
    assert_eq!(kernel.external, external);
    assert!(kernel.cipher.is_none() && kernel.signatures.is_empty());
    let algos: Vec<&str> = kernel.hashes.iter().map(|h| h.algo.as_str()).collect();
    assert_eq!(
        algos,
        [
            "crc16-ccitt",
            "crc32",
            "md5",
            "sha1",
            "sha256",
            "sha384",
            "sha512"
        ]
    );
    let lens: Vec<usize> = kernel.hashes.iter().map(|h| h.value.len()).collect();
    assert_eq!(lens, [2, 4, 16, 20, 32, 48, 64]);
    assert_eq!(fit.images[1].image_type.as_deref(), Some("flat_dt"));
    assert_eq!(fit.images[1].load, Some(0x8300_0000));
    assert_eq!(fit.images[1].entry, None);
    assert_eq!(fit.images[4].hashes.len(), 0);

    assert_eq!(fit.default_config.as_deref(), Some("conf-1"));
    let conf = fit.default_configuration().unwrap();
    assert_eq!(conf.description.as_deref(), Some("plain"));
    assert_eq!(conf.kernel.as_deref(), Some("kernel"));
    assert_eq!(conf.ramdisk.as_deref(), Some("ramdisk"));
    assert_eq!(conf.fdt, ["fdt-1"]);
    assert!(conf.overlays().is_empty());
    assert_eq!(conf.loadables, ["script"]);
    assert_eq!(conf.compatible, ["fstool,test"]);
    assert_eq!(conf.images(), ["kernel", "ramdisk", "fdt-1", "script"]);
    let conf2 = &fit.configurations[1];
    assert_eq!(conf2.name, "conf-2");
    assert_eq!(conf2.fdt, ["fdt-1", "fdto-1"]);
    assert_eq!(conf2.overlays(), ["fdto-1"]);
    assert_eq!(conf2.loadables, ["script", "ramdisk"]);
    assert_eq!(conf2.ramdisk, None);

    assert_eq!(
        names(&mut fs, &mut dev),
        ["kernel", "fdt-1", "fdto-1", "ramdisk", "script"]
    );
    assert_eq!(contents(&mut fs, &mut dev, "fdt-1"), BOARD);
    assert_eq!(contents(&mut fs, &mut dev, "fdto-1"), OVERLAY);
    assert_eq!(contents(&mut fs, &mut dev, "ramdisk"), RAMDISK);
    assert_eq!(contents(&mut fs, &mut dev, "script"), SCRIPT);
    assert_eq!(raw(&fs, &mut dev, "kernel"), &LEGACY_GZIP[64..]);
    for name in ["kernel", "fdt-1", "fdto-1", "ramdisk", "script"] {
        fs.verify(&mut dev, name).unwrap();
    }
    let attrs = fs.getattr(&mut dev, Path::new("/ramdisk")).unwrap();
    assert_eq!(attrs.size, RAMDISK.len() as u64);
    assert_eq!(attrs.mtime, EPOCH);
    #[cfg(feature = "gzip")]
    {
        assert_eq!(contents(&mut fs, &mut dev, "kernel"), KERNEL);
        let attrs = fs.getattr(&mut dev, Path::new("/kernel")).unwrap();
        assert_eq!(attrs.size, KERNEL.len() as u64);
    }
}

#[test]
fn fit_embedded_data() {
    check_hashes_fit(FIT_HASHES, false);
    let (fs, _) = open(FIT_HASHES);
    assert_eq!(fs.fit().unwrap().header.version, 17);
    assert_eq!(fs.fit().unwrap().size, FIT_HASHES.len() as u64);
    assert_eq!(fs.trailing().len, 0);
}

#[test]
fn fit_external_data_offset() {
    check_hashes_fit(FIT_EXTERNAL, true);
    let (fs, _) = open(FIT_EXTERNAL);
    let fit = fs.fit().unwrap();
    // data-offset counts from the end of the tree, rounded up to 4.
    let base = u64::from(fit.header.total_size).div_ceil(4) * 4;
    assert_eq!(fit.images[0].data.unwrap().offset, base);
    // mkimage pads the file to four bytes.
    assert_eq!(fit.size.div_ceil(4) * 4, FIT_EXTERNAL.len() as u64);
    assert!(fs.trailing().len < 4);
}

#[test]
fn fit_external_data_position() {
    check_hashes_fit(FIT_EXTPOS, true);
    let (fs, _) = open(FIT_EXTPOS);
    let fit = fs.fit().unwrap();
    assert_eq!(fit.images[0].data.unwrap().offset, 0x800);
    // External data that points outside the device is refused at open.
    let mut dev = MemoryBackend::from_bytes(FIT_EXTPOS[..FIT_EXTPOS.len() - 8].to_vec());
    assert!(Uboot::open(&mut dev).is_err());
}

#[test]
fn fit_older_device_tree_versions() {
    for (version, bytes) in [
        (1, &include_bytes!("uboot_fit_v1.itb")[..]),
        (2, include_bytes!("uboot_fit_v2.itb")),
        (3, include_bytes!("uboot_fit_v3.itb")),
        (16, include_bytes!("uboot_fit_v16.itb")),
    ] {
        check_hashes_fit(bytes, false);
        let (fs, _) = open(bytes);
        assert_eq!(fs.fit().unwrap().header.version, version);
    }
}

/// Each hash algorithm is enforced on its own: corrupting one stored
/// value fails the component and names the algorithm.
#[test]
fn fit_each_hash_algorithm_is_verified() {
    let (fs, _) = open(FIT_HASHES);
    let kernel = fs.fit().unwrap().images[0].clone();
    for hash in &kernel.hashes {
        let mut bad = FIT_HASHES.to_vec();
        let at = find_prop_value(&bad, &hash.value);
        bad[at] ^= 0x01;
        let mut dev = MemoryBackend::from_bytes(bad);
        let mut fs = Uboot::open(&mut dev).unwrap();
        let err = fs.verify(&mut dev, "kernel").unwrap_err().to_string();
        assert!(err.contains(&format!("{} mismatch", hash.algo)), "{err}");
        assert!(try_contents(&mut fs, &mut dev, "kernel").is_err());
        // Other components are unaffected.
        assert_eq!(contents(&mut fs, &mut dev, "ramdisk"), RAMDISK);
    }
    // Damaged payload: every algorithm notices; lenient serves it anyway.
    let mut bad = FIT_HASHES.to_vec();
    let at = find(&bad, RAMDISK) + 700;
    bad[at] ^= 0x10;
    let mut dev = MemoryBackend::from_bytes(bad);
    let mut fs = Uboot::open(&mut dev).unwrap();
    let err = try_contents(&mut fs, &mut dev, "ramdisk").unwrap_err();
    assert!(err.to_string().contains("sha1 mismatch"), "{err}");
    let list = fs.list_path(&mut dev, "/").unwrap();
    assert_eq!(list[3].size, 0);
    let mut fs = Uboot::open_with(
        &mut dev,
        Options {
            lenient: true,
            ..Options::default()
        },
    )
    .unwrap();
    let got = contents(&mut fs, &mut dev, "ramdisk");
    assert_eq!(got.len(), RAMDISK.len());
    assert_ne!(got, RAMDISK);
}

#[test]
fn fit_every_compression() {
    let (mut fs, mut dev) = open(FIT_COMP);
    let fit = fs.fit().unwrap().clone();
    assert_eq!(fit.images.len(), 6);
    assert_eq!(fit.images[0].load, Some(0x80000));
    assert_eq!(
        names(&mut fs, &mut dev),
        [
            "kernel-gzip",
            "kernel-bzip2",
            "kernel-lzma",
            "kernel-lzo",
            "kernel-lz4",
            "kernel-zstd"
        ]
    );
    let enabled = [
        ("gzip", cfg!(feature = "gzip")),
        ("bzip2", cfg!(feature = "bzip2")),
        ("lzma", cfg!(feature = "lzma")),
        ("lzo", cfg!(feature = "lzo")),
        ("lz4", cfg!(feature = "lz4")),
        ("zstd", cfg!(feature = "zstd")),
    ];
    for (i, (codec, on)) in enabled.into_iter().enumerate() {
        let name = format!("kernel-{codec}");
        assert_eq!(
            fs.members()[i].compression,
            Compression::from_name(codec).ok_or(String::new())
        );
        assert_eq!(
            raw(&fs, &mut dev, &name).len() as u64,
            fit.images[i].data.unwrap().len
        );
        match try_contents(&mut fs, &mut dev, &name) {
            Ok(data) => {
                assert!(on, "{codec} decoded without its feature");
                assert_eq!(data, KERNEL, "{codec}");
            }
            Err(fstool::Error::Unsupported(msg)) => {
                assert!(!on, "{codec}: {msg}");
                assert!(msg.contains(codec), "{msg}");
            }
            Err(e) => panic!("{codec}: {e}"),
        }
    }
}

// ---------------------------------------------------------------- cipher

fn cipher_keys_manual() -> Vec<CipherKey> {
    vec![
        CipherKey::new("k128", include_bytes!("uboot_key_k128.bin"))
            .with_iv("iv", include_bytes!("uboot_key_iv.bin")),
        CipherKey::new("k192", include_bytes!("uboot_key_k192.bin")),
        CipherKey::new("k256", include_bytes!("uboot_key_k256.bin")),
    ]
}

fn check_cipher_fit(bytes: &[u8], keys: Vec<CipherKey>) {
    let opts = Options {
        cipher_keys: keys,
        ..Options::default()
    };
    let (mut fs, mut dev) = open_with(bytes, opts);
    let fit = fs.fit().unwrap().clone();
    let algos: Vec<&str> = fit
        .images
        .iter()
        .map(|i| i.cipher.as_ref().unwrap().algo.as_str())
        .collect();
    assert_eq!(algos, ["aes128", "aes192", "aes256"]);
    let kernel = &fit.images[0];
    let cipher = kernel.cipher.as_ref().unwrap();
    assert_eq!(cipher.key_name_hint.as_deref(), Some("k128"));
    assert_eq!(cipher.iv_name_hint.as_deref(), Some("iv"));
    assert_eq!(cipher.iv, None);
    assert_eq!(kernel.unciphered_size, Some(LEGACY_GZIP.len() as u64 - 64));
    // mkimage generated the IVs of the other two and stored them.
    assert_eq!(
        fit.images[1]
            .cipher
            .as_ref()
            .unwrap()
            .iv
            .as_ref()
            .unwrap()
            .len(),
        16
    );
    assert!(fs.members().iter().all(|m| m.ciphered));

    assert_eq!(contents(&mut fs, &mut dev, "ramdisk-aes192"), RAMDISK);
    assert_eq!(contents(&mut fs, &mut dev, "fdt-aes256"), BOARD);
    #[cfg(feature = "gzip")]
    assert_eq!(contents(&mut fs, &mut dev, "kernel-aes128"), KERNEL);
    let sizes: Vec<u64> = fs
        .list_path(&mut dev, "/")
        .unwrap()
        .iter()
        .skip(1)
        .map(|e| e.size)
        .collect();
    assert_eq!(sizes, [RAMDISK.len() as u64, BOARD.len() as u64]);
    // The stored payload is ciphertext, padded to the AES block.
    let stored = raw(&fs, &mut dev, "ramdisk-aes192");
    assert_eq!(stored.len(), RAMDISK.len().div_ceil(16) * 16);
    assert_ne!(&stored[..RAMDISK.len()], RAMDISK);
    // Hashes cover the ciphertext, so they verify without any key.
    fs.verify(&mut dev, "kernel-aes128").unwrap();
}

#[test]
fn fit_cipher_with_supplied_keys() {
    check_cipher_fit(FIT_CIPHER, cipher_keys_manual());
    check_cipher_fit(FIT_CIPHER_EXT, cipher_keys_manual());
}

#[test]
fn fit_cipher_with_control_device_tree_keys() {
    let keys = ControlKeys::from_fdt(CIPHER_CTRL).unwrap();
    assert_eq!(keys.cipher_keys.len(), 3);
    assert!(keys.keys.is_empty());
    let mut lens: Vec<usize> = keys.cipher_keys.iter().map(|k| k.key.len()).collect();
    lens.sort_unstable();
    assert_eq!(lens, [16, 24, 32]);
    check_cipher_fit(FIT_CIPHER, keys.cipher_keys.clone());
    let opts = Options::default().with_control_keys(keys);
    let (mut fs, mut dev) = open_with(FIT_CIPHER, opts);
    assert_eq!(contents(&mut fs, &mut dev, "fdt-aes256"), BOARD);
}

#[test]
fn fit_cipher_without_or_with_wrong_keys() {
    let (mut fs, mut dev) = open(FIT_CIPHER);
    assert_eq!(
        names(&mut fs, &mut dev),
        ["kernel-aes128", "ramdisk-aes192", "fdt-aes256"]
    );
    for name in ["kernel-aes128", "ramdisk-aes192", "fdt-aes256"] {
        let err = try_contents(&mut fs, &mut dev, name).unwrap_err();
        assert!(matches!(err, fstool::Error::InvalidArgument(_)), "{err}");
        assert!(err.to_string().contains("encrypted"), "{err}");
        assert!(!raw(&fs, &mut dev, name).is_empty());
    }
    // Right name, wrong length: not accepted for aes192.
    let opts = Options {
        cipher_keys: vec![CipherKey::new("k192", &[7u8; 16])],
        ..Options::default()
    };
    let (mut fs, mut dev) = open_with(FIT_CIPHER, opts);
    assert!(try_contents(&mut fs, &mut dev, "ramdisk-aes192").is_err());
    // Named IV missing.
    let opts = Options {
        cipher_keys: vec![CipherKey::new("k128", include_bytes!("uboot_key_k128.bin"))],
        ..Options::default()
    };
    let (mut fs, mut dev) = open_with(FIT_CIPHER, opts);
    let err = try_contents(&mut fs, &mut dev, "kernel-aes128").unwrap_err();
    assert!(err.to_string().contains("IV"), "{err}");
    // Wrong key bytes: the plaintext is garbage, never the input.
    let opts = Options {
        cipher_keys: vec![CipherKey::new("k256", &[9u8; 32])],
        ..Options::default()
    };
    let (mut fs, mut dev) = open_with(FIT_CIPHER, opts);
    let got = contents(&mut fs, &mut dev, "fdt-aes256");
    assert_eq!(got.len(), BOARD.len());
    assert_ne!(got, BOARD);
}

// ------------------------------------------------------------ signatures

#[cfg(not(feature = "uboot-sig"))]
#[test]
fn required_keys_need_the_signature_feature() {
    use fstool::fs::uboot::{PublicKey, Required};
    let key = PublicKey::rsa("k", &[1; 256], &[1, 0, 1]).with_required(Some(Required::Image));
    let mut dev = MemoryBackend::from_bytes(FIT_HASHES.to_vec());
    let opts = Options {
        keys: vec![key],
        ..Options::default()
    };
    assert!(matches!(
        Uboot::open_with(&mut dev, opts),
        Err(fstool::Error::Unsupported(_))
    ));
    // Signature nodes are still parsed.
    let (fs, _) = open(include_bytes!("uboot_fit_sig_rsa2048.itb"));
    let fit = fs.fit().unwrap();
    assert_eq!(fit.images[0].signatures[0].algo, "sha256,rsa2048");
    assert_eq!(fit.configurations[0].signatures[0].value.len(), 256);
}

#[cfg(feature = "uboot-sig")]
mod signatures {
    use super::*;
    use fstool::fs::uboot::{
        EcCurve, KeyMaterial, PublicKey, Required, RequiredMode, SignatureResult, SignedTarget,
    };

    const CTRL: &[u8] = include_bytes!("uboot_ctrl.dtb");

    /// Position of the last occurrence of `needle` in `hay`.
    fn rfind(hay: &[u8], needle: &[u8]) -> usize {
        hay.windows(needle.len())
            .rposition(|w| w == needle)
            .expect("pattern present in fixture")
    }
    const SIG_RSA2048: &[u8] = include_bytes!("uboot_fit_sig_rsa2048.itb");

    /// (fixture, algo, key name, padding)
    const SIGNED: [(&[u8], &str, &str, &str); 7] = [
        (SIG_RSA2048, "sha256,rsa2048", "rsa2048", "pkcs-1.5"),
        (
            include_bytes!("uboot_fit_sig_rsa3072.itb"),
            "sha384,rsa3072",
            "rsa3072",
            "pss",
        ),
        (
            include_bytes!("uboot_fit_sig_rsa4096.itb"),
            "sha512,rsa4096",
            "rsa4096",
            "pkcs-1.5",
        ),
        // Signed, then payloads moved out of the tree (-E).
        (
            include_bytes!("uboot_fit_sig_rsa2048pss.itb"),
            "sha1,rsa2048",
            "rsa2048",
            "pss",
        ),
        (
            include_bytes!("uboot_fit_sig_ecdsa256.itb"),
            "sha256,ecdsa256",
            "ec256",
            "pkcs-1.5",
        ),
        (
            include_bytes!("uboot_fit_sig_ecdsa384.itb"),
            "sha384,ecdsa384",
            "ec384",
            "pkcs-1.5",
        ),
        (
            include_bytes!("uboot_fit_sig_ecdsa521.itb"),
            "sha512,secp521r1",
            "ec521",
            "pkcs-1.5",
        ),
    ];

    /// The keys of the control tree, none required. mkimage 2026.10
    /// truncates P-521 points there to 64 bytes, so that key is replaced
    /// by the real point as OpenSSL prints it.
    fn keys() -> Vec<PublicKey> {
        let point = include_bytes!("uboot_ec521_pub.bin");
        let mut keys: Vec<PublicKey> = ControlKeys::from_fdt(CTRL)
            .unwrap()
            .keys
            .into_iter()
            .filter(|k| k.name != "ec521")
            .map(|k| k.with_required(None))
            .collect();
        keys.push(PublicKey::ecdsa(
            "ec521",
            EcCurve::P521,
            &point[..66],
            &point[66..],
        ));
        keys
    }

    fn key(name: &str, required: Option<Required>) -> PublicKey {
        keys()
            .into_iter()
            .find(|k| k.name == name)
            .unwrap()
            .with_required(required)
    }

    fn with_keys(keys: Vec<PublicKey>) -> Options {
        Options {
            keys,
            ..Options::default()
        }
    }

    #[test]
    fn control_device_tree_keys() {
        let ctrl = ControlKeys::from_fdt(CTRL).unwrap();
        assert_eq!(ctrl.required_mode, RequiredMode::All);
        assert!(ctrl.cipher_keys.is_empty());
        let mut names: Vec<&str> = ctrl.keys.iter().map(|k| k.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["ec256", "ec384", "ec521", "rsa2048", "rsa3072", "rsa4096"]
        );
        // `mkimage -r` marked every key required; the configuration
        // signature is written last, so that is what sticks.
        assert!(ctrl.keys.iter().all(|k| k.required == Some(Required::Conf)));
        for k in &ctrl.keys {
            match (&k.material, k.name.as_str()) {
                (KeyMaterial::Rsa { modulus, exponent }, name) => {
                    let bits: usize = name.trim_start_matches("rsa").parse().unwrap();
                    assert_eq!(modulus.len(), bits / 8);
                    assert_eq!(exponent.as_slice(), [0, 0, 0, 0, 0, 1, 0, 1]);
                }
                (KeyMaterial::Ecdsa { curve, x, y }, "ec256") => {
                    assert_eq!(*curve, EcCurve::P256);
                    assert_eq!((x.len(), y.len()), (32, 32));
                }
                (KeyMaterial::Ecdsa { curve, x, y }, "ec384") => {
                    assert_eq!(*curve, EcCurve::P384);
                    assert_eq!((x.len(), y.len()), (48, 48));
                }
                (KeyMaterial::Ecdsa { curve, x, y }, _) => {
                    assert_eq!(*curve, EcCurve::P521);
                    // mkimage 2026.10 drops the top bits of P-521 points.
                    assert_eq!((x.len(), y.len()), (64, 64));
                }
            }
        }
    }

    #[test]
    fn every_signature_algorithm_verifies() {
        for (bytes, algo, key_name, padding) in SIGNED {
            let (mut fs, mut dev) = open_with(bytes, with_keys(keys()));
            let fit = fs.fit().unwrap().clone();
            let image_sig = &fit.images[0].signatures[0];
            assert_eq!(image_sig.algo, algo);
            assert_eq!(image_sig.key_name_hint.as_deref(), Some(key_name));
            assert_eq!(image_sig.padding.as_deref(), Some(padding));
            assert_eq!(image_sig.signer_name.as_deref(), Some("mkimage"));
            assert_eq!(image_sig.signer_version.as_deref(), Some("2026.10"));
            assert_eq!(image_sig.timestamp, Some(EPOCH));
            assert_eq!(image_sig.path, "/images/kernel/signature-1");
            let conf_sig = &fit.configurations[0].signatures[0];
            assert_eq!(conf_sig.sign_images, ["kernel", "fdt", "ramdisk"]);
            assert_eq!(
                conf_sig.hashed_nodes,
                [
                    "/",
                    "/configurations/conf-1",
                    "/images/kernel",
                    "/images/kernel/hash-1",
                    "/images/fdt-1",
                    "/images/fdt-1/hash-1",
                    "/images/ramdisk",
                    "/images/ramdisk/hash-1"
                ]
            );
            assert!(conf_sig.hashed_strings.is_some());

            let report = fs.signatures(&mut dev).unwrap();
            assert_eq!(report.len(), 2, "{algo}");
            assert_eq!(report[0].target, SignedTarget::Image("kernel".into()));
            assert_eq!(
                report[1].target,
                SignedTarget::Configuration("conf-1".into())
            );
            for status in &report {
                assert_eq!(status.algo, algo);
                assert_eq!(
                    status.result,
                    SignatureResult::Verified {
                        keys: vec![key_name.to_string()]
                    },
                    "{algo} {}",
                    status.path
                );
            }
            assert_eq!(contents(&mut fs, &mut dev, "ramdisk"), RAMDISK);
            assert_eq!(contents(&mut fs, &mut dev, "fdt-1"), BOARD);
        }
    }

    #[test]
    fn no_key_and_wrong_key() {
        let (mut fs, mut dev) = open(SIG_RSA2048);
        let report = fs.signatures(&mut dev).unwrap();
        assert!(report.iter().all(|s| s.result == SignatureResult::NoKey));

        // A key of the right kind and size that did not sign: Failed.
        let mut other = key("rsa2048", None);
        if let KeyMaterial::Rsa { modulus, .. } = &mut other.material {
            let n = modulus.len();
            modulus[n - 2] ^= 0x10;
        }
        let (mut fs, mut dev) = open_with(SIG_RSA2048, with_keys(vec![other]));
        let report = fs.signatures(&mut dev).unwrap();
        assert!(
            report
                .iter()
                .all(|s| matches!(s.result, SignatureResult::Failed(_))),
            "{report:?}"
        );
        // Keys of another size or kind cannot check it at all.
        let others = vec![key("rsa4096", None), key("ec256", None)];
        let (mut fs, mut dev) = open_with(SIG_RSA2048, with_keys(others));
        let report = fs.signatures(&mut dev).unwrap();
        assert!(
            report
                .iter()
                .all(|s| matches!(s.result, SignatureResult::Unsupported(_))),
            "{report:?}"
        );
    }

    #[test]
    fn key_from_pem_matches_control_tree() {
        let pem = include_str!("uboot_rsa2048_pub.pem");
        let from_pem = PublicKey::rsa_from_spki_pem("rsa2048", pem).unwrap();
        let KeyMaterial::Rsa { modulus, exponent } = &from_pem.material else {
            panic!("expected RSA");
        };
        let KeyMaterial::Rsa {
            modulus: ctrl_modulus,
            ..
        } = key("rsa2048", None).material
        else {
            panic!("expected RSA");
        };
        assert_eq!(*modulus, ctrl_modulus);
        assert_eq!(exponent.as_slice(), [1, 0, 1]);
        let (mut fs, mut dev) = open_with(SIG_RSA2048, with_keys(vec![from_pem]));
        let report = fs.signatures(&mut dev).unwrap();
        assert!(
            report
                .iter()
                .all(|s| matches!(s.result, SignatureResult::Verified { .. }))
        );
        assert!(PublicKey::rsa_from_spki_pem("x", "not pem").is_err());
    }

    #[test]
    fn tampering_is_detected() {
        for (bytes, algo, key_name, _) in SIGNED {
            let (fs, _) = open(bytes);
            let fit = fs.fit().unwrap().clone();
            let kernel = fit.images[0].data.unwrap();

            // Payload: the image signature and the hash both fail.
            let mut bad = bytes.to_vec();
            bad[kernel.offset as usize + 100] ^= 0x04;
            let mut dev = MemoryBackend::from_bytes(bad);
            let mut fs = Uboot::open_with(&mut dev, with_keys(keys())).unwrap();
            let report = fs.signatures(&mut dev).unwrap();
            assert!(
                matches!(report[0].result, SignatureResult::Failed(_)),
                "{algo}"
            );
            // The configuration signature covers hashes, not payloads.
            assert!(matches!(report[1].result, SignatureResult::Verified { .. }));
            assert!(fs.verify(&mut dev, "kernel").is_err());

            // A hash value the configuration signature covers.
            let mut bad = bytes.to_vec();
            let at = find_prop_value(&bad, &fit.images[2].hashes[0].value);
            bad[at + 3] ^= 0x01;
            let mut dev = MemoryBackend::from_bytes(bad);
            let mut fs = Uboot::open_with(&mut dev, with_keys(keys())).unwrap();
            let report = fs.signatures(&mut dev).unwrap();
            assert!(matches!(report[0].result, SignatureResult::Verified { .. }));
            assert!(
                matches!(report[1].result, SignatureResult::Failed(_)),
                "{algo}"
            );

            // Configuration content (which fdt it selects).
            let mut bad = bytes.to_vec();
            let at = rfind(&bad, b"fdt-1\0\0\0\0\0\0\x03");
            bad[at + 4] = b'2';
            let mut dev = MemoryBackend::from_bytes(bad);
            let mut fs = Uboot::open_with(&mut dev, with_keys(keys())).unwrap();
            let report = fs.signatures(&mut dev).unwrap();
            assert!(
                matches!(report[1].result, SignatureResult::Failed(_)),
                "{algo}"
            );

            // The signature value itself.
            let mut bad = bytes.to_vec();
            let at = find_prop_value(&bad, &fit.configurations[0].signatures[0].value);
            bad[at + 9] ^= 0x20;
            let mut dev = MemoryBackend::from_bytes(bad);
            let required = key(key_name, Some(Required::Conf));
            let mut fs = Uboot::open_with(&mut dev, with_keys(vec![required])).unwrap();
            let report = fs.signatures(&mut dev).unwrap();
            assert!(
                matches!(report[1].result, SignatureResult::Failed(_)),
                "{algo}"
            );
            assert!(try_contents(&mut fs, &mut dev, "ramdisk").is_err());
        }
    }

    #[test]
    fn required_key_semantics() {
        for (bytes, algo, key_name, _) in SIGNED {
            // required = "conf": every image the signed configuration
            // covers opens.
            let conf = key(key_name, Some(Required::Conf));
            let (mut fs, mut dev) = open_with(bytes, with_keys(vec![conf.clone()]));
            assert_eq!(contents(&mut fs, &mut dev, "ramdisk"), RAMDISK, "{algo}");
            assert_eq!(contents(&mut fs, &mut dev, "fdt-1"), BOARD);
            fs.verify(&mut dev, "kernel").unwrap();

            // required = "image": only the kernel carries an image
            // signature.
            let image = key(key_name, Some(Required::Image));
            let (mut fs, mut dev) = open_with(bytes, with_keys(vec![image.clone()]));
            fs.verify(&mut dev, "kernel").unwrap();
            let err = try_contents(&mut fs, &mut dev, "ramdisk").unwrap_err();
            assert!(err.to_string().contains("required key"), "{err}");
            let list = fs.list_path(&mut dev, "/").unwrap();
            assert_eq!(list.len(), 3);
            assert_eq!(list[2].size, 0);
            // Lenient mode does not enforce it.
            let lenient = Options {
                lenient: true,
                ..with_keys(vec![image])
            };
            let (mut fs, mut dev) = open_with(bytes, lenient);
            assert_eq!(contents(&mut fs, &mut dev, "ramdisk"), RAMDISK);

            // A required key that signed nothing here.
            let stranger = if key_name == "rsa4096" {
                "ec384"
            } else {
                "rsa4096"
            };
            for kind in [Required::Conf, Required::Image] {
                let k = key(stranger, Some(kind));
                let (mut fs, mut dev) = open_with(bytes, with_keys(vec![k]));
                assert!(try_contents(&mut fs, &mut dev, "ramdisk").is_err());
                assert!(fs.verify(&mut dev, "kernel").is_err());
            }
            // Two keys required for configurations: all must verify by
            // default, one is enough with required-mode = "any".
            let two = vec![conf.clone(), key(stranger, Some(Required::Conf))];
            let (mut fs, mut dev) = open_with(bytes, with_keys(two.clone()));
            assert!(try_contents(&mut fs, &mut dev, "ramdisk").is_err());
            let any = Options {
                required_mode: RequiredMode::Any,
                ..with_keys(two)
            };
            let (mut fs, mut dev) = open_with(bytes, any);
            assert_eq!(contents(&mut fs, &mut dev, "ramdisk"), RAMDISK);
        }
        // An unsigned FIT fails any required key.
        let conf = key("rsa2048", Some(Required::Conf));
        let (mut fs, mut dev) = open_with(FIT_HASHES, with_keys(vec![conf]));
        assert!(try_contents(&mut fs, &mut dev, "ramdisk").is_err());
        // The truncated P-521 key of the control tree cannot verify.
        let truncated = ControlKeys::from_fdt(CTRL)
            .unwrap()
            .keys
            .into_iter()
            .filter(|k| k.name == "ec521")
            .collect();
        let (mut fs, mut dev) = open_with(SIGNED[6].0, with_keys(truncated));
        assert!(try_contents(&mut fs, &mut dev, "ramdisk").is_err());
        assert!(
            fs.signatures(&mut dev)
                .unwrap()
                .iter()
                .all(|s| !matches!(s.result, SignatureResult::Verified { .. }))
        );
        // The control tree as written by mkimage requires all six keys.
        let opts = Options::default().with_control_keys(ControlKeys::from_fdt(CTRL).unwrap());
        let (mut fs, mut dev) = open_with(SIG_RSA2048, opts);
        assert!(try_contents(&mut fs, &mut dev, "ramdisk").is_err());
    }

    #[test]
    fn damaged_signed_images_never_panic() {
        let (bytes, ..) = SIGNED[0];
        for pos in (0..bytes.len()).step_by(41) {
            let mut bad = bytes.to_vec();
            bad[pos] ^= 0xa5;
            let mut dev = MemoryBackend::from_bytes(bad);
            let required = key("rsa2048", Some(Required::Conf));
            if let Ok(mut fs) = Uboot::open_with(&mut dev, with_keys(vec![required])) {
                let _ = fs.signatures(&mut dev);
                exercise(&mut fs, &mut dev);
            }
        }
    }
}

// ------------------------------------------------------------ robustness

/// Drive every read path; errors are fine, panics are not.
fn exercise(fs: &mut Uboot, dev: &mut MemoryBackend) {
    let _ = fs.signatures(dev);
    let Ok(list) = fs.list_path(dev, "/") else {
        return;
    };
    assert!(list.len() <= 5000);
    for entry in list {
        let _ = fs.getattr(dev, Path::new(&entry.name));
        if let Ok(mut r) = fs.open_file_reader(dev, &entry.name) {
            let mut sink = Vec::new();
            let _ = r.read_to_end(&mut sink);
            assert!(sink.len() <= 1 << 24, "runaway component");
        }
        if let Ok(mut r) = fs.open_raw(dev, &entry.name) {
            let mut sink = Vec::new();
            let _ = r.read_to_end(&mut sink);
        }
    }
    let _ = fs.statfs(dev);
}

fn exercise_modes(bytes: Vec<u8>, modes: &[bool]) {
    for &lenient in modes {
        let mut dev = MemoryBackend::from_bytes(bytes.clone());
        let _ = uboot::probe(&mut dev);
        let opts = Options {
            lenient,
            cipher_keys: cipher_keys_manual(),
            max_decoded_size: 1 << 22,
            ..Options::default()
        };
        if let Ok(mut fs) = Uboot::open_with(&mut dev, opts) {
            exercise(&mut fs, &mut dev);
        }
    }
}

fn exercise_bytes(bytes: Vec<u8>) {
    exercise_modes(bytes, &[false, true]);
}

const ROBUST: [&[u8]; 9] = [
    LEGACY_NONE,
    LEGACY_GZIP,
    LEGACY_MULTI,
    LEGACY_SCRIPT,
    LEGACY_CONCAT,
    FIT_HASHES,
    FIT_EXTPOS,
    FIT_CIPHER_EXT,
    include_bytes!("uboot_fit_v3.itb"),
];

#[test]
fn truncated_images_never_panic() {
    for img in ROBUST {
        let mut cuts: Vec<usize> = (0..img.len().min(600)).collect();
        cuts.extend((600..img.len()).step_by(97));
        cuts.extend(img.len().saturating_sub(70)..img.len());
        for cut in cuts {
            exercise_bytes(img[..cut].to_vec());
        }
    }
}

#[test]
fn corrupted_images_never_panic() {
    for img in ROBUST {
        let legacy = img.starts_with(&[0x27, 0x05, 0x19, 0x56]);
        // Legacy: the header and the multi/script table, byte by byte.
        // FIT: metadata and payloads are interleaved, so the whole tree is
        // covered - densely at the start, sampled (at a stride coprime to
        // the 4-byte token grid) after it.
        let span = if legacy {
            200.min(img.len())
        } else {
            img.len()
        };
        let dense = if legacy { span } else { 400 };
        let positions = (0..dense.min(span)).chain((dense..span).step_by(29));
        for pos in positions {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut bad = img.to_vec();
                bad[pos] ^= flip;
                if legacy {
                    fix_header_crc(&mut bad, 0);
                }
                // Lenient mode skips verification and so reaches the
                // decoders with damaged input.
                exercise_modes(bad, if pos < dense { &[false, true] } else { &[true] });
            }
        }
        // Whole words replaced by hostile values.
        let stride = if legacy { 4 } else { 44 };
        for pos in (0..span.saturating_sub(4)).step_by(stride) {
            for word in [0u32, 1, 0xffff_ffff, 0x7fff_fffc, 0x8000_0000, 9] {
                let mut bad = img.to_vec();
                bad[pos..pos + 4].copy_from_slice(&word.to_be_bytes());
                if legacy {
                    fix_header_crc(&mut bad, 0);
                }
                exercise_modes(bad, &[true]);
            }
        }
    }
}

/// Hand-built hostile inputs that no generator produces.
#[test]
fn hostile_structures_are_rejected() {
    // A multi-file image whose size table never ends or overruns the data.
    for table in [vec![0xffu8; 64], vec![0, 0, 0, 9, 0, 0, 0, 0, 1, 2, 3]] {
        let mut img = LEGACY_MULTI[..64].to_vec();
        img[12..16].copy_from_slice(&(table.len() as u32).to_be_bytes());
        img.extend_from_slice(&table);
        fix_header_crc(&mut img, 0);
        let mut dev = MemoryBackend::from_bytes(img);
        assert!(uboot::probe(&mut dev).unwrap());
        assert!(Uboot::open(&mut dev).is_err());
    }
    // A script without the length table is served whole.
    let mut img = LEGACY_SCRIPT[..64].to_vec();
    let body = b"\xff\xff\xff\xffecho raw\n";
    img[12..16].copy_from_slice(&(body.len() as u32).to_be_bytes());
    img[24..28].copy_from_slice(&crc32(body).to_be_bytes());
    img.extend_from_slice(body);
    fix_header_crc(&mut img, 0);
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = Uboot::open(&mut dev).unwrap();
    assert_eq!(contents(&mut fs, &mut dev, "image-0"), body);

    // A device tree nested deeper than any FIT: BEGIN_NODE "images" at
    // depth 1, then 100 nested nodes.
    let mut st = Vec::new();
    let begin = |st: &mut Vec<u8>, name: &[u8]| {
        st.extend_from_slice(&1u32.to_be_bytes());
        st.extend_from_slice(name);
        st.push(0);
        while !st.len().is_multiple_of(4) {
            st.push(0);
        }
    };
    begin(&mut st, b"");
    begin(&mut st, b"images");
    for _ in 0..100 {
        begin(&mut st, b"n");
    }
    for _ in 0..102 {
        st.extend_from_slice(&2u32.to_be_bytes());
    }
    st.extend_from_slice(&9u32.to_be_bytes());
    let mut dtb = Vec::new();
    for word in [
        0xd00d_feedu32,
        40 + st.len() as u32,
        40,
        40 + st.len() as u32,
        40,
        17,
        16,
        0,
        0,
        st.len() as u32,
    ] {
        dtb.extend_from_slice(&word.to_be_bytes());
    }
    dtb.extend_from_slice(&st);
    let mut dev = MemoryBackend::from_bytes(dtb);
    assert!(uboot::probe(&mut dev).unwrap());
    let err = Uboot::open(&mut dev).err().unwrap();
    assert!(err.to_string().contains("too deep"), "{err}");
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev =
        fstool::block::MemoryBackend::from_bytes(include_bytes!("uboot_legacy_bzip2.img").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Uboot);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "uboot");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
