//! Android dynamic-partition `super` reader tests against images written by
//! AOSP `lpmake`, cross-checked with `lpunpack`.
//!
//! Fixtures (see `tests/android_super_mkfixtures.sh` for the exact commands)
//! come from otatools.zip of ci.android.com build 17174557
//! (aosp-android-latest-release, aosp_cf_x86_64_only_phone-userdebug), run in
//! `docker run --rm --platform linux/amd64 amd64/debian:stable-slim`:
//!
//! - `android_super_raw.img`: raw image, metadata 1.0, 2 slots, 2 groups.
//! - `android_super_vab.simg`: Android sparse image, `--virtual-ab` (header
//!   1.2), 3 slots.
//! - `android_super_retrofit_{system,vendor}.simg`: one retrofit super that
//!   spans two block devices; `system_a` has an extent on each.
//!
//! lpmake cannot emit zero extents or the 1.1 `UPDATED` attribute, so those
//! are covered by patching the lpmake image in the test (tables rewritten,
//! SHA-256 checksums recomputed).
#![cfg(feature = "android-super")]

use fstool::block::android_super::{self, ExtentTarget, Options, Super};
use fstool::block::{BlockDevice, MemoryBackend};
use purecrypto::hash::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};

const RAW: &[u8] = include_bytes!("android_super_raw.img");
const VAB: &[u8] = include_bytes!("android_super_vab.simg");
const RETRO_SYSTEM: &[u8] = include_bytes!("android_super_retrofit_system.simg");
const RETRO_VENDOR: &[u8] = include_bytes!("android_super_retrofit_vendor.simg");

/// The generator the fixture script uses for partition payloads.
fn pattern(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (x >> 16) as u8
        })
        .collect()
}

fn dev(bytes: &[u8]) -> Box<dyn BlockDevice> {
    Box::new(MemoryBackend::from_bytes(bytes.to_vec()))
}

fn read_all(sup: &Super, name: &str) -> Vec<u8> {
    let mut p = sup.partition(name).unwrap();
    let mut out = vec![0; p.total_size() as usize];
    p.read_at(0, &mut out).unwrap();
    // The streaming interface agrees with positional reads.
    let mut streamed = Vec::new();
    p.seek(SeekFrom::Start(0)).unwrap();
    p.read_to_end(&mut streamed).unwrap();
    assert_eq!(streamed, out);
    out
}

#[test]
fn raw_image_metadata_and_contents() {
    assert!(android_super::probe(&mut MemoryBackend::from_bytes(RAW.to_vec())).unwrap());
    let sup = android_super::open(dev(RAW)).unwrap();
    let g = sup.geometry();
    assert_eq!(
        (
            g.metadata_max_size,
            g.metadata_slot_count,
            g.logical_block_size,
            g.from_backup
        ),
        (4096, 2, 4096, false)
    );
    assert_eq!(sup.slot(), 0);
    for s in sup.slot_status() {
        assert!(s.primary_valid && s.backup_valid);
    }
    let m = sup.metadata();
    assert_eq!(
        (m.major_version, m.minor_version, m.header_size),
        (10, 0, 128)
    );
    assert!(!m.is_virtual_ab());
    let groups: Vec<_> = m
        .groups
        .iter()
        .map(|g| (g.name.as_str(), g.maximum_size))
        .collect();
    assert_eq!(groups, [("default", 0), ("main", 40960), ("other", 8192)]);
    let parts: Vec<_> = m
        .partitions
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                p.attributes,
                p.size,
                m.groups[p.group_index as usize].name.as_str(),
                p.num_extents,
            )
        })
        .collect();
    assert_eq!(
        parts,
        [
            ("system", android_super::ATTR_READONLY, 16384, "main", 1),
            ("vendor", android_super::ATTR_READONLY, 12288, "main", 1),
            ("product", 0, 4096, "other", 1),
            ("scratch", 0, 0, "other", 0),
        ]
    );
    assert_eq!(m.block_devices.len(), 1);
    assert_eq!(m.block_devices[0].partition_name, "super");
    assert_eq!(m.block_devices[0].size, 65536);

    assert_eq!(read_all(&sup, "system"), pattern(11, 16384));
    // The partition is larger than its image; the tail was never written.
    let vendor = read_all(&sup, "vendor");
    assert_eq!(vendor[..8192], pattern(12, 8192)[..]);
    assert!(vendor[8192..].iter().all(|&b| b == 0));
    assert_eq!(read_all(&sup, "product"), pattern(13, 4096));
    assert!(read_all(&sup, "scratch").is_empty());
    assert!(sup.partition("missing").is_err());

    // Unaligned reads across the middle of a partition.
    let mut p = sup.partition("system").unwrap();
    let mut buf = [0; 1000];
    p.read_at(7777, &mut buf).unwrap();
    assert_eq!(buf[..], pattern(11, 16384)[7777..8777]);
    assert!(p.read_at(16000, &mut buf).is_err());

    // The super itself reads as the raw device.
    let mut sup = sup;
    assert_eq!(sup.total_size(), RAW.len() as u64);
    let mut raw = vec![0; RAW.len()];
    sup.read_at(0, &mut raw).unwrap();
    assert_eq!(raw, RAW);
}

#[test]
fn sparse_virtual_ab_image() {
    assert!(android_super::probe(&mut MemoryBackend::from_bytes(VAB.to_vec())).unwrap());
    let sup = android_super::open(dev(VAB)).unwrap();
    let g = sup.geometry();
    assert_eq!((g.metadata_max_size, g.metadata_slot_count), (8192, 3));
    assert_eq!(sup.slot_status().len(), 3);
    let m = sup.metadata();
    assert_eq!(
        (m.major_version, m.minor_version, m.header_size),
        (10, 2, 256)
    );
    assert!(m.is_virtual_ab());
    assert_eq!(m.flags & android_super::HEADER_FLAG_VIRTUAL_AB, 1);
    let names: Vec<_> = m.partitions.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["system_a", "vendor_a", "system_b"]);
    assert_eq!(read_all(&sup, "system_a"), pattern(11, 16384));
    assert_eq!(read_all(&sup, "vendor_a"), pattern(12, 8192));
    assert!(read_all(&sup, "system_b").is_empty());
    // Every slot carries the same tables in an lpmake image.
    for slot in 0..3 {
        assert_eq!(sup.slot_metadata(slot).unwrap(), m);
        let mut p = sup.partition_in_slot(slot, "vendor_a").unwrap();
        let mut buf = vec![0; 8192];
        p.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern(12, 8192));
    }
    assert!(sup.slot_metadata(3).is_none());
    // The un-sparsed device is exposed with its full size.
    assert_eq!(sup.total_size(), 131072);
}

#[test]
fn retrofit_super_spans_two_devices() {
    // Without the second device the metadata opens, but a partition with an
    // extent on it cannot be mapped.
    let alone = android_super::open(dev(RETRO_SYSTEM)).unwrap();
    let m = alone.metadata();
    let devices: Vec<_> = m
        .block_devices
        .iter()
        .map(|d| (d.partition_name.as_str(), d.size))
        .collect();
    assert_eq!(devices, [("system_a", 49152), ("vendor_a", 20480)]);
    let system = &m.partitions[0];
    assert_eq!(system.name, "system_a");
    let targets: Vec<_> = m
        .partition_extents(system)
        .iter()
        .map(|e| match e.target {
            ExtentTarget::Linear { device, .. } => device,
            ExtentTarget::Zero => u32::MAX,
        })
        .collect();
    assert_eq!(targets, [0, 1]);
    assert!(alone.partition("system_a").is_err());
    assert!(alone.partition("vendor_a").is_err());

    for name in ["vendor_a", "vendor", ""] {
        let sup = android_super::open_with(
            dev(RETRO_SYSTEM),
            Options::default().device(name, dev(RETRO_VENDOR)),
        )
        .unwrap();
        assert_eq!(read_all(&sup, "system_a"), pattern(14, 24576), "{name:?}");
        assert_eq!(read_all(&sup, "vendor_a"), pattern(15, 12288), "{name:?}");
    }
    let wrong = android_super::open_with(
        dev(RETRO_SYSTEM),
        Options::default().device("odm_a", dev(RETRO_VENDOR)),
    )
    .unwrap();
    assert!(wrong.partition("vendor_a").is_err());
}

const GEOMETRY: usize = 4096;
const PRIMARY: usize = 12288;
const SLOT: usize = 4096;

#[test]
fn backup_copies_are_used() {
    // Primary geometry destroyed.
    let mut img = RAW.to_vec();
    img[GEOMETRY + 41] ^= 1;
    let sup = android_super::open(dev(&img)).unwrap();
    assert!(sup.geometry().from_backup);
    assert_eq!(read_all(&sup, "system"), pattern(11, 16384));
    // Both geometry blocks destroyed.
    img[2 * GEOMETRY + 41] ^= 1;
    assert!(android_super::open(dev(&img)).is_err());
    assert!(!android_super::probe(&mut MemoryBackend::from_bytes(img)).unwrap());

    // Primary metadata of slot 0 destroyed (tables checksum).
    let mut img = RAW.to_vec();
    img[PRIMARY + 200] ^= 0x40;
    let sup = android_super::open(dev(&img)).unwrap();
    let st = &sup.slot_status()[0];
    assert!(!st.primary_valid && st.backup_valid);
    assert!(st.primary_error.as_deref().unwrap().contains("checksum"));
    assert_eq!(sup.slot(), 0);
    assert_eq!(read_all(&sup, "product"), pattern(13, 4096));

    // Backup of slot 0 destroyed as well (header checksum): slot 1 is chosen.
    img[PRIMARY + 2 * SLOT + 6] ^= 1;
    let sup = android_super::open(dev(&img)).unwrap();
    let st = &sup.slot_status()[0];
    assert!(!st.primary_valid && !st.backup_valid);
    assert_eq!(sup.slot(), 1);
    assert!(sup.slot_metadata(0).is_none());
    assert_eq!(read_all(&sup, "system"), pattern(11, 16384));
    assert!(android_super::open_with(dev(&img), Options::default().slot(0)).is_err());
    let sup = android_super::open_with(dev(&img), Options::default().slot(1)).unwrap();
    assert_eq!(sup.slot(), 1);
}

/// Rewrite the primary metadata of slot 0 through `edit(header, tables)` and
/// recompute both checksums.
fn patch_metadata(img: &mut [u8], edit: impl FnOnce(&mut [u8], &mut [u8])) {
    let header_size = u32::from_le_bytes(img[PRIMARY + 8..PRIMARY + 12].try_into().unwrap());
    let tables_size = u32::from_le_bytes(img[PRIMARY + 44..PRIMARY + 48].try_into().unwrap());
    let (hs, ts) = (header_size as usize, tables_size as usize);
    let (header, rest) = img[PRIMARY..].split_at_mut(hs);
    let tables = &mut rest[..ts];
    edit(header, tables);
    header[48..80].copy_from_slice(&Sha256::digest(tables));
    header[12..44].fill(0);
    let sum = Sha256::digest(header);
    header[12..44].copy_from_slice(&sum);
}

#[test]
fn zero_extents_and_minor_version_1() {
    let mut img = RAW.to_vec();
    patch_metadata(&mut img, |header, tables| {
        header[6] = 1; // minor version 1
        let parts = u32::from_le_bytes(header[80..84].try_into().unwrap()) as usize;
        let extents = u32::from_le_bytes(header[92..96].try_into().unwrap()) as usize;
        // vendor (partition 1): UPDATED attribute, new in 1.1.
        tables[parts + 52 + 36] |= android_super::ATTR_UPDATED as u8;
        // product (extent 2): dm-zero target.
        tables[extents + 2 * 24 + 8] = 1;
    });
    let sup = android_super::open(dev(&img)).unwrap();
    assert!(sup.slot_status()[0].primary_valid);
    let m = sup.metadata();
    assert_eq!(m.minor_version, 1);
    assert_eq!(
        m.partitions[1].attributes,
        android_super::ATTR_READONLY | android_super::ATTR_UPDATED
    );
    assert_eq!(m.extents[2].target, ExtentTarget::Zero);
    assert_eq!(read_all(&sup, "product"), vec![0; 4096]);
    assert_eq!(read_all(&sup, "system"), pattern(11, 16384));

    // Structural damage with valid checksums is rejected, and the backup
    // copy takes over.
    for (what, edit) in [("extent index", 40usize), ("group index", 48)] {
        let mut img = RAW.to_vec();
        patch_metadata(&mut img, |header, tables| {
            let parts = u32::from_le_bytes(header[80..84].try_into().unwrap()) as usize;
            tables[parts + edit..parts + edit + 4].copy_from_slice(&1000u32.to_le_bytes());
        });
        let sup = android_super::open(dev(&img)).unwrap();
        assert!(!sup.slot_status()[0].primary_valid, "{what}");
        assert_eq!(read_all(&sup, "system"), pattern(11, 16384));
    }
    // An extent past the end of the device fails when the partition is
    // opened, not with a panic on read.
    let mut img = RAW.to_vec();
    patch_metadata(&mut img, |header, tables| {
        let extents = u32::from_le_bytes(header[92..96].try_into().unwrap()) as usize;
        tables[extents + 12..extents + 20].copy_from_slice(&(u64::MAX / 4).to_le_bytes());
    });
    let sup = android_super::open(dev(&img)).unwrap();
    assert!(sup.partition("system").is_err());
    assert!(sup.partition("vendor").is_ok());
}

fn exercise(devices: Vec<Vec<u8>>) {
    let mut it = devices.into_iter();
    let first = it.next().unwrap();
    let _ = android_super::probe(&mut MemoryBackend::from_bytes(first.clone()));
    let mut options = Options::default();
    for d in it {
        options = options.device("", dev(&d));
    }
    let Ok(mut sup) = android_super::open_with(dev(&first), options) else {
        return;
    };
    let mut buf = vec![0; 4096];
    let _ = sup.read_at(0, &mut buf);
    for slot in 0..sup.geometry().metadata_slot_count {
        let Some(m) = sup.slot_metadata(slot) else {
            continue;
        };
        for p in &m.partitions {
            if let Ok(mut part) = sup.partition_in_slot(slot, &p.name) {
                let size = part.total_size().min(1 << 20);
                let mut off = 0;
                while off < size {
                    let n = (size - off).min(4096) as usize;
                    let _ = part.read_at(off, &mut buf[..n]);
                    off += n as u64;
                }
            }
        }
    }
}

#[test]
fn truncated_images_never_panic() {
    for len in (0..RAW.len())
        .step_by(509)
        .chain([4096, 8192, 12288, 12289, 16384])
    {
        exercise(vec![RAW[..len].to_vec()]);
    }
    for len in (0..VAB.len()).step_by(997).chain(0..64) {
        exercise(vec![VAB[..len].to_vec()]);
    }
    for len in (0..RETRO_VENDOR.len()).step_by(499) {
        exercise(vec![RETRO_SYSTEM.to_vec(), RETRO_VENDOR[..len].to_vec()]);
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    // Geometry and every metadata copy of the raw image, bit by bit over
    // the structured part.
    let regions = [
        (GEOMETRY, 64),
        (2 * GEOMETRY, 64),
        (PRIMARY, 700),
        (PRIMARY + SLOT, 700),
    ];
    for (start, len) in regions {
        for pos in start..start + len {
            for bit in [0x01, 0x80, 0xff] {
                let mut img = RAW.to_vec();
                img[pos] ^= bit;
                exercise(vec![img]);
            }
        }
    }
    // The same damage with valid checksums reaches the table validation.
    let tables_size =
        u32::from_le_bytes(RAW[PRIMARY + 44..PRIMARY + 48].try_into().unwrap()) as usize;
    for pos in 0..128 + tables_size {
        for bit in [0x01, 0x80, 0xff] {
            let mut img = RAW.to_vec();
            // Destroy the backup so a rejected primary is not papered over.
            img[PRIMARY + 2 * SLOT] ^= 1;
            patch_metadata(&mut img, |header, tables| {
                if (12..44).contains(&pos) || (48..80).contains(&pos) {
                    return;
                }
                if pos < 128 {
                    header[pos] ^= bit;
                } else {
                    tables[pos - 128] ^= bit;
                }
            });
            exercise(vec![img]);
        }
    }
    // Sparse container headers.
    for pos in 0..28 + 12 * 4 {
        for bit in [0x01, 0x80, 0xff] {
            let mut img = VAB.to_vec();
            img[pos] ^= bit;
            exercise(vec![img]);
        }
    }
    for pos in (0..RETRO_SYSTEM.len().min(40000)).step_by(61) {
        let mut img = RETRO_SYSTEM.to_vec();
        img[pos] ^= 0xff;
        exercise(vec![img, RETRO_VENDOR.to_vec()]);
    }
}
