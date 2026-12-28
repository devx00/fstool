//! Android boot image reader tests against images written by AOSP
//! `mkbootimg`, cross-checked with `unpack_bootimg`.
//!
//! Fixtures (exact commands: `tests/android_boot_mkfixtures.sh`):
//!
//! - `mkbootimg`, `unpack_bootimg`, `avbtool` 1.4.0 from otatools.zip of
//!   ci.android.com build 17174557 (aosp-android-latest-release,
//!   aosp_cf_x86_64_only_phone-userdebug), run in
//!   `docker run --rm --platform linux/amd64 amd64/debian:stable-slim`:
//!   `v0` (page 2048, second stage, 614-byte command line), `v1` (page 4096,
//!   recovery DTBO), `v2` (page 8192, second, recovery ACPIO, DTB), `v3`,
//!   `v4` (boot signature slot filled with an avbtool vbmeta blob, the way
//!   `certify_bootimg` does), `init_boot` (v4, ramdisk only), `vendor_v3`,
//!   `vendor_v4` (three ramdisk fragments, bootconfig), `v3_avb` (signed hash
//!   footer), `init_boot_avb` (unsigned hash footer), `v3_vbmeta` (bare
//!   vbmeta blob appended, no footer).
//! - `legacy_dt`: osm0sis/mkbootimg (commit in `android_boot_legacy.txt`)
//!   built in `debian:trixie-slim`, `--dt` with a `QCDT` blob.
//!
//! Section payloads are regenerated here by the generator the script uses.
#![cfg(feature = "android-boot")]

use fstool::block::MemoryBackend;
use fstool::fs::android_boot::{
    self, AndroidBoot, AvbDescriptor, DtKind, Header, OsVersion, RamdiskType,
};
use fstool::fs::{EntryKind, Filesystem};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const V0: &[u8] = include_bytes!("android_boot_v0.img");
const V1: &[u8] = include_bytes!("android_boot_v1.img");
const V2: &[u8] = include_bytes!("android_boot_v2.img");
const V3: &[u8] = include_bytes!("android_boot_v3.img");
const V4: &[u8] = include_bytes!("android_boot_v4.img");
const INIT_BOOT: &[u8] = include_bytes!("android_boot_init_boot.img");
const VENDOR_V3: &[u8] = include_bytes!("android_boot_vendor_v3.img");
const VENDOR_V4: &[u8] = include_bytes!("android_boot_vendor_v4.img");
const V3_AVB: &[u8] = include_bytes!("android_boot_v3_avb.img");
const INIT_BOOT_AVB: &[u8] = include_bytes!("android_boot_init_boot_avb.img");
const V3_VBMETA: &[u8] = include_bytes!("android_boot_v3_vbmeta.img");
const LEGACY_DT: &[u8] = include_bytes!("android_boot_legacy_dt.img");

const ALL: &[&[u8]] = &[
    V0,
    V1,
    V2,
    V3,
    V4,
    INIT_BOOT,
    VENDOR_V3,
    VENDOR_V4,
    V3_AVB,
    INIT_BOOT_AVB,
    V3_VBMETA,
    LEGACY_DT,
];

fn pattern(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (x >> 16) as u8
        })
        .collect()
}

fn kernel() -> Vec<u8> {
    pattern(1, 5000)
}
fn ramdisk() -> Vec<u8> {
    pattern(2, 3001)
}
fn second() -> Vec<u8> {
    pattern(3, 2049)
}
fn recovery_dtbo() -> Vec<u8> {
    pattern(4, 1234)
}
fn dtb() -> Vec<u8> {
    pattern(5, 4097)
}

fn open(bytes: &[u8]) -> (AndroidBoot, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(bytes.to_vec());
    assert!(android_boot::probe(&mut dev).unwrap());
    let fs = AndroidBoot::open(&mut dev).unwrap();
    (fs, dev)
}

fn names(fs: &AndroidBoot, dev: &mut MemoryBackend) -> Vec<String> {
    fs.list_path(dev, "/")
        .unwrap()
        .into_iter()
        .map(|e| {
            assert_eq!(e.kind, EntryKind::Regular);
            e.name
        })
        .collect()
}

fn contents(fs: &AndroidBoot, dev: &mut MemoryBackend, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    fs.open_file_reader(dev, path)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

#[test]
fn header_v0() {
    let (fs, mut dev) = open(V0);
    let h = fs.boot_header().unwrap();
    assert_eq!(
        (h.header_version, h.page_size, h.header_size),
        (0, 2048, 1632)
    );
    assert_eq!(h.kernel_addr, 0x1000_8000);
    assert_eq!(h.ramdisk_addr, 0x1100_0000);
    assert_eq!(h.second_addr, 0x10f0_0000);
    assert_eq!(h.tags_addr, 0x1000_0100);
    assert_eq!(h.name, "fstoolv0");
    assert_eq!(
        h.os_version,
        Some(OsVersion {
            major: 11,
            minor: 0,
            patch: 0,
            patch_year: 2021,
            patch_month: 5
        })
    );
    // The command line overflows into the extra field.
    let want = format!("console=ttyS0 {:0600}", 7);
    assert_eq!(h.cmdline.len(), 511);
    assert_eq!(h.extra_cmdline.len(), want.len() - 511);
    assert_eq!(h.full_cmdline(), want);
    assert_ne!(h.id, [0; 32]);
    assert!(!h.is_init_boot());
    assert_eq!(h.dt_kind, None);
    // Sections start on page boundaries, in order.
    assert_eq!((h.kernel.offset, h.kernel.size), (2048, 5000));
    assert_eq!((h.ramdisk.offset, h.ramdisk.size), (2048 + 6144, 3001));
    assert_eq!((h.second.offset, h.second.size), (2048 + 6144 + 4096, 2049));
    assert_eq!(fs.image_size(), V0.len() as u64);

    assert_eq!(names(&fs, &mut dev), ["kernel", "ramdisk", "second"]);
    assert_eq!(contents(&fs, &mut dev, "kernel"), kernel());
    assert_eq!(contents(&fs, &mut dev, "/ramdisk"), ramdisk());
    assert_eq!(contents(&fs, &mut dev, "second"), second());
    assert!(fs.open_file_reader(&mut dev, "dtb").is_err());
    assert!(fs.open_file_reader(&mut dev, "kernel/x").is_err());
    assert!(fs.open_file_reader(&mut dev, "/").is_err());
    assert!(fs.list_path(&mut dev, "kernel").is_err());
    assert!(fs.avb().footer.is_none() && fs.avb().vbmeta.is_none());
}

#[test]
fn header_v1_and_v2() {
    let (fs, mut dev) = open(V1);
    let h = fs.boot_header().unwrap();
    assert_eq!(
        (h.header_version, h.page_size, h.header_size),
        (1, 4096, 1648)
    );
    assert_eq!(h.name, "fstoolv1");
    assert_eq!(h.cmdline, "v1 cmdline");
    assert_eq!(h.extra_cmdline, "");
    let os = h.os_version.unwrap();
    assert_eq!((os.major, os.patch_year, os.patch_month), (9, 2019, 1));
    assert_eq!(h.recovery_dtbo_offset, h.recovery_dtbo.offset);
    assert_eq!(names(&fs, &mut dev), ["kernel", "ramdisk", "recovery_dtbo"]);
    assert_eq!(contents(&fs, &mut dev, "kernel"), kernel());
    assert_eq!(contents(&fs, &mut dev, "ramdisk"), ramdisk());
    assert_eq!(contents(&fs, &mut dev, "recovery_dtbo"), recovery_dtbo());

    let (fs, mut dev) = open(V2);
    let h = fs.boot_header().unwrap();
    assert_eq!(
        (h.header_version, h.page_size, h.header_size),
        (2, 8192, 1660)
    );
    assert_eq!(h.name, "fstoolv2");
    assert_eq!(h.dtb_addr, 0x1000_0000 + 0x1f0_0000);
    let os = h.os_version.unwrap();
    assert_eq!((os.major, os.minor, os.patch), (10, 1, 2));
    assert_eq!((os.patch_year, os.patch_month), (2020, 12));
    assert_eq!(h.recovery_dtbo_offset, h.recovery_dtbo.offset);
    assert_eq!(
        names(&fs, &mut dev),
        ["kernel", "ramdisk", "second", "recovery_dtbo", "dtb"]
    );
    assert_eq!(contents(&fs, &mut dev, "kernel"), kernel());
    assert_eq!(contents(&fs, &mut dev, "ramdisk"), ramdisk());
    assert_eq!(contents(&fs, &mut dev, "second"), second());
    assert_eq!(contents(&fs, &mut dev, "recovery_dtbo"), recovery_dtbo());
    assert_eq!(contents(&fs, &mut dev, "dtb"), dtb());
    assert_eq!(fs.image_size(), V2.len() as u64);
}

#[test]
fn header_v3_v4_and_init_boot() {
    let (fs, mut dev) = open(V3);
    let h = fs.boot_header().unwrap();
    assert_eq!(
        (h.header_version, h.page_size, h.header_size),
        (3, 4096, 1580)
    );
    assert_eq!(h.cmdline, "v3 cmdline");
    let os = h.os_version.unwrap();
    assert_eq!((os.major, os.patch_year, os.patch_month), (12, 2022, 3));
    assert!(!h.is_init_boot());
    assert_eq!(names(&fs, &mut dev), ["kernel", "ramdisk"]);
    assert_eq!(contents(&fs, &mut dev, "kernel"), kernel());
    assert_eq!(contents(&fs, &mut dev, "ramdisk"), ramdisk());

    let (fs, mut dev) = open(V4);
    let h = fs.boot_header().unwrap();
    assert_eq!((h.header_version, h.header_size), (4, 1584));
    assert_eq!(h.cmdline, "v4 cmdline");
    assert_eq!((h.signature.offset, h.signature.size), (16384, 4096));
    assert_eq!(
        names(&fs, &mut dev),
        ["kernel", "ramdisk", "boot_signature"]
    );
    assert_eq!(contents(&fs, &mut dev, "kernel"), kernel());
    assert_eq!(contents(&fs, &mut dev, "ramdisk"), ramdisk());
    let sig = contents(&fs, &mut dev, "boot_signature");
    assert_eq!(&sig[..4], b"AVB0");
    // The signature is a vbmeta blob describing the image before it.
    let v = fs.avb().boot_signature.as_ref().unwrap();
    assert_eq!(v.algorithm_type, 1);
    assert_eq!(v.rollback_index, 7);
    assert!(v.release_string.starts_with("avbtool 1.4.0"));
    assert_eq!(v.signature.size, 256);
    assert!(v.descriptors.iter().any(|d| matches!(
        d,
        AvbDescriptor::Property { key, value } if key == "gki" && value == b"certified"
    )));
    assert!(v.descriptors.iter().any(|d| matches!(
        d,
        AvbDescriptor::Hash { image_size: 16384, hash_algorithm, partition_name, salt, digest, .. }
            if hash_algorithm == "sha256" && partition_name == "boot"
                && salt == &[0xa1, 0xb2, 0xc3, 0xd4] && digest.len() == 32
    )));
    assert!(fs.avb().vbmeta.is_none());

    let (fs, mut dev) = open(INIT_BOOT);
    let h = fs.boot_header().unwrap();
    assert_eq!(h.header_version, 4);
    assert!(h.is_init_boot());
    assert_eq!(h.os_version, None);
    assert_eq!(names(&fs, &mut dev), ["ramdisk"]);
    assert_eq!(contents(&fs, &mut dev, "ramdisk"), ramdisk());
}

#[test]
fn vendor_boot_v3_and_v4() {
    let (fs, mut dev) = open(VENDOR_V3);
    assert!(fs.boot_header().is_none());
    let h = fs.vendor_boot_header().unwrap();
    assert_eq!(
        (h.header_version, h.page_size, h.header_size),
        (3, 4096, 2112)
    );
    assert_eq!(h.cmdline, "vendor v3 cmdline");
    assert_eq!(h.name, "vendorv3");
    assert_eq!(h.kernel_addr, 0x2000_8000);
    assert!(h.ramdisks.is_empty());
    assert_eq!(names(&fs, &mut dev), ["vendor_ramdisk", "dtb"]);
    assert_eq!(contents(&fs, &mut dev, "vendor_ramdisk"), pattern(8, 2500));
    assert_eq!(contents(&fs, &mut dev, "dtb"), dtb());

    let (fs, mut dev) = open(VENDOR_V4);
    let Header::VendorBoot(h) = fs.header() else {
        panic!("not a vendor boot image");
    };
    assert_eq!(
        (h.header_version, h.page_size, h.header_size),
        (4, 2048, 2128)
    );
    assert_eq!(h.cmdline, "vendor v4 cmdline");
    assert_eq!(h.name, "vendorv4");
    assert_eq!(h.dtb_addr, 0x11f0_0000);
    assert_eq!(h.ramdisk_table_entry_size, 108);
    assert_eq!(h.ramdisk_table.size, 324);
    let table: Vec<_> = h
        .ramdisks
        .iter()
        .map(|r| (r.ramdisk_type, r.name.as_str(), r.section.size))
        .collect();
    assert_eq!(
        table,
        [
            (RamdiskType::Platform, "", 2500),
            (RamdiskType::Dlkm, "dlkm", 777),
            (RamdiskType::Recovery, "recovery", 4096),
        ]
    );
    assert_eq!(h.ramdisks[1].board_id[0], 0x11);
    assert_eq!(h.ramdisks[1].board_id[15], 0xff);
    assert_eq!(h.ramdisks[0].board_id, [0; 16]);
    assert_eq!(
        names(&fs, &mut dev),
        [
            "vendor_ramdisk",
            "vendor_ramdisk00",
            "vendor_ramdisk01",
            "vendor_ramdisk02",
            "dtb",
            "bootconfig"
        ]
    );
    let whole = [pattern(8, 2500), pattern(6, 777), pattern(7, 4096)].concat();
    assert_eq!(contents(&fs, &mut dev, "vendor_ramdisk"), whole);
    assert_eq!(
        contents(&fs, &mut dev, "vendor_ramdisk00"),
        pattern(8, 2500)
    );
    assert_eq!(contents(&fs, &mut dev, "vendor_ramdisk01"), pattern(6, 777));
    assert_eq!(
        contents(&fs, &mut dev, "vendor_ramdisk02"),
        pattern(7, 4096)
    );
    assert_eq!(contents(&fs, &mut dev, "dtb"), dtb());
    assert_eq!(
        contents(&fs, &mut dev, "bootconfig"),
        b"androidboot.hardware=fstool\nandroidboot.slot_suffix=_a\n"
    );
}

#[test]
fn legacy_device_tree_image() {
    let (fs, mut dev) = open(LEGACY_DT);
    let h = fs.boot_header().unwrap();
    assert_eq!((h.header_version, h.page_size), (0, 2048));
    assert_eq!(h.name, "legacydt");
    assert_eq!(h.cmdline, "legacy dt cmdline");
    assert_eq!(h.dt_kind, Some(DtKind::Qcdt));
    assert_eq!(h.dt.size, 3004);
    let os = h.os_version.unwrap();
    assert_eq!((os.major, os.minor, os.patch), (6, 0, 1));
    assert_eq!((os.patch_year, os.patch_month), (2016, 8));
    assert_eq!(names(&fs, &mut dev), ["kernel", "ramdisk", "second", "dt"]);
    assert_eq!(contents(&fs, &mut dev, "kernel"), kernel());
    assert_eq!(contents(&fs, &mut dev, "ramdisk"), ramdisk());
    assert_eq!(contents(&fs, &mut dev, "second"), second());
    let dt = contents(&fs, &mut dev, "dt");
    assert_eq!(&dt[..4], b"QCDT");
    assert_eq!(dt[4..], pattern(9, 3000)[..]);

    // Other containers are recognised by their magic.
    for (magic, kind) in [
        (&b"DTBH"[..], DtKind::Dtbh),
        (&[0xd0, 0x0d, 0xfe, 0xed][..], DtKind::Fdt),
        (&b"????"[..], DtKind::Unknown),
    ] {
        let mut img = LEGACY_DT.to_vec();
        let off = h.dt.offset as usize;
        img[off..off + 4].copy_from_slice(magic);
        let (fs, _) = open(&img);
        assert_eq!(fs.boot_header().unwrap().dt_kind, Some(kind));
    }
}

#[test]
fn avb_footer_and_appended_vbmeta() {
    let (fs, mut dev) = open(V3_AVB);
    let footer = fs.avb().footer.unwrap();
    assert_eq!((footer.version_major, footer.version_minor), (1, 0));
    assert_eq!(footer.original_image_size, 16384);
    assert_eq!(footer.vbmeta_offset, 16384);
    assert_eq!(fs.image_size(), 16384);
    let v = fs.avb().vbmeta.as_ref().unwrap();
    assert_eq!(v.section.offset, footer.vbmeta_offset);
    assert_eq!(v.section.size, footer.vbmeta_size);
    assert_eq!(v.algorithm_type, 1);
    assert_eq!(v.public_key.size, 520);
    assert!(v.descriptors.iter().any(|d| matches!(
        d,
        AvbDescriptor::Property { key, value }
            if key == "com.android.build.boot.os_version" && value == b"12"
    )));
    assert!(v.descriptors.iter().any(|d| matches!(
        d,
        AvbDescriptor::Hash { image_size: 16384, partition_name, salt, .. }
            if partition_name == "boot" && salt == &[0x00, 0x11, 0x22, 0x33]
    )));
    assert_eq!(names(&fs, &mut dev), ["kernel", "ramdisk", "vbmeta"]);
    assert_eq!(contents(&fs, &mut dev, "kernel"), kernel());
    let blob = contents(&fs, &mut dev, "vbmeta");
    assert_eq!(blob.len() as u64, footer.vbmeta_size);
    assert_eq!(&blob[..4], b"AVB0");

    let (fs, mut dev) = open(INIT_BOOT_AVB);
    let footer = fs.avb().footer.unwrap();
    assert_eq!(footer.original_image_size, 8192);
    let v = fs.avb().vbmeta.as_ref().unwrap();
    assert_eq!(v.algorithm_type, 0);
    assert_eq!(v.signature.size, 0);
    assert!(v.descriptors.iter().any(|d| matches!(
        d,
        AvbDescriptor::Hash { image_size: 8192, partition_name, salt, .. }
            if partition_name == "init_boot" && salt == &[0xca, 0xfe]
    )));
    assert!(fs.boot_header().unwrap().is_init_boot());
    assert_eq!(names(&fs, &mut dev), ["ramdisk", "vbmeta"]);
    assert_eq!(contents(&fs, &mut dev, "ramdisk"), ramdisk());

    // No footer: the blob sits right after the last section.
    let (fs, mut dev) = open(V3_VBMETA);
    assert!(fs.avb().footer.is_none());
    let v = fs.avb().vbmeta.as_ref().unwrap();
    assert_eq!(v.section.offset, 16384);
    assert_eq!(v.rollback_index, 3);
    assert_eq!(v.algorithm_type, 1);
    assert_eq!(
        v.section.size,
        256 + v.authentication_data_block_size + v.auxiliary_data_block_size
    );
    assert_eq!(names(&fs, &mut dev), ["kernel", "ramdisk", "vbmeta"]);
    assert_eq!(
        contents(&fs, &mut dev, "vbmeta"),
        V3_VBMETA[16384..16384 + v.section.size as usize]
    );

    // A footer pointing outside the device is tolerated; the blob is then
    // found where it sits, right after the image.
    let mut img = V3_AVB.to_vec();
    let at = img.len() - 64 + 20;
    img[at..at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    let (fs, mut dev) = open(&img);
    assert!(fs.avb().footer.is_some());
    assert_eq!(fs.avb().vbmeta.as_ref().unwrap().section.offset, 16384);
    assert_eq!(names(&fs, &mut dev), ["kernel", "ramdisk", "vbmeta"]);
}

#[test]
fn filesystem_trait_attrs_seek_statfs() {
    let mut dev = MemoryBackend::from_bytes(V2.to_vec());
    let mut fs = AndroidBoot::open(&mut dev).unwrap();
    let root = fs.getattr(&mut dev, Path::new("/")).unwrap();
    assert_eq!(
        (root.kind, root.mode, root.inode),
        (EntryKind::Dir, 0o555, 1)
    );
    let entries = fs.list(&mut dev, Path::new("/")).unwrap();
    assert_eq!(entries.len(), 5);
    for e in &entries {
        let a = fs
            .getattr(&mut dev, Path::new("/").join(&e.name).as_path())
            .unwrap();
        assert_eq!((a.kind, a.mode, a.nlink), (EntryKind::Regular, 0o444, 1));
        assert_eq!((a.size, a.inode), (e.size, e.inode));
        assert_eq!((a.uid, a.gid, a.mtime, a.rdev), (0, 0, 0, 0));
    }
    assert!(fs.getattr(&mut dev, Path::new("/nope")).is_err());
    assert!(Filesystem::read_symlink(&mut fs, &mut dev, Path::new("/kernel")).is_err());
    assert!(fs.remove(&mut dev, Path::new("/kernel")).is_err());
    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(st.block_size, 8192);
    assert_eq!(st.blocks, V2.len() as u64 / 8192);
    assert_eq!((st.blocks_free, st.inodes), (0, 6));

    let mut r = fs.open_file_ro(&mut dev, Path::new("/dtb")).unwrap();
    assert_eq!(r.len(), 4097);
    let want = dtb();
    r.seek(SeekFrom::Start(4000)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, want[4000..]);
    r.seek(SeekFrom::End(-10)).unwrap();
    let mut ten = [0; 10];
    r.read_exact(&mut ten).unwrap();
    assert_eq!(ten[..], want[4087..]);
    assert_eq!(r.seek(SeekFrom::Current(100)).unwrap(), 4197);
    assert_eq!(r.read(&mut ten).unwrap(), 0);
    assert!(r.seek(SeekFrom::Current(-10_000)).is_err());
}

#[test]
fn reader_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<AndroidBoot>();
}

#[test]
fn probe_rejects_foreign_data() {
    for bytes in [vec![], vec![0; 100], vec![0xff; 8192], b"ANDROID".to_vec()] {
        let mut dev = MemoryBackend::from_bytes(bytes);
        assert!(!android_boot::probe(&mut dev).unwrap());
        assert!(AndroidBoot::open(&mut dev).is_err());
    }
    // Unknown vendor boot versions are refused, not misread.
    let mut img = VENDOR_V3.to_vec();
    img[8] = 5;
    assert!(AndroidBoot::open(&mut MemoryBackend::from_bytes(img)).is_err());
}

fn exercise(img: Vec<u8>) {
    let mut dev = MemoryBackend::from_bytes(img);
    let _ = android_boot::probe(&mut dev);
    let Ok(fs) = AndroidBoot::open(&mut dev) else {
        return;
    };
    let Ok(entries) = fs.list_path(&mut dev, "/") else {
        return;
    };
    for e in entries {
        if let Ok(mut r) = fs.open_file_reader(&mut dev, &e.name) {
            let mut buf = Vec::new();
            let _ = r.read_to_end(&mut buf);
        }
    }
}

#[test]
fn truncated_images_never_panic() {
    for img in ALL {
        for len in (0..img.len()).step_by(211).chain(0..64) {
            exercise(img[..len].to_vec());
        }
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    for img in ALL {
        // Header fields (sizes, versions, page size) and the vendor table.
        let head = (0..48).chain(1560..1700).chain(2040..2140);
        for pos in head.filter(|&p| p < img.len()) {
            for bit in [0x01, 0x10, 0x80, 0xff] {
                let mut bad = img.to_vec();
                bad[pos] ^= bit;
                exercise(bad);
            }
        }
        // The AVB footer and the start of whatever follows the header page.
        let tail = img.len().saturating_sub(64)..img.len();
        for pos in tail.chain((2048..img.len().min(24000)).step_by(37)) {
            for bit in [0x01, 0xff] {
                let mut bad = img.to_vec();
                bad[pos] ^= bit;
                exercise(bad);
            }
        }
    }
    // vbmeta headers and descriptors, byte by byte.
    for (img, start) in [(V3_AVB, 16384usize), (V4, 16384), (V3_VBMETA, 16384)] {
        for pos in start..start + 1400 {
            for bit in [0x01, 0x80, 0xff] {
                let mut bad = img.to_vec();
                bad[pos] ^= bit;
                exercise(bad);
            }
        }
    }
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev =
        fstool::block::MemoryBackend::from_bytes(include_bytes!("android_boot_v4.img").to_vec());
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::AndroidBoot);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "android-boot");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
