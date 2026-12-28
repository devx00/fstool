//! UBI reader tests against images written by `ubinize`.
//!
//! Fixtures: `tests/ubi_*.img.zst`, produced by `tests/ubi_mkfixtures.sh`
//! with ubinize and mkfs.ubifs from mtd-utils 2.3.0 (Debian trixie package
//! `mtd-utils 1:2.3.0-1`) run as plain-file generators in a container, then
//! compressed with `zstd -19` (hence the `zstd` feature gate):
//!
//! - `ubi_nand.img`: `ubinize -p 16KiB -m 512 -s 256 -Q 305419896` — VID
//!   header in a sub-page (offset 256); volumes 0 `rootfs` (dynamic UBIFS,
//!   autoresize), 1 `kernel` (static, 40000 bytes over three LEBs), 4
//!   `aligned` (static, `vol_alignment=1000`), 7 `second fs` (dynamic
//!   UBIFS), 9 `scratch` (dynamic, no content).
//! - `ubi_nor.img`: `ubinize -p 64KiB -m 1 -e 7 -Q 1` — VID header right
//!   after the EC header (offset 64); volumes 2 `nor-fs`, 3 `blob`.
//! - `ubi_2k.img`: `ubinize -p 128KiB -m 2048 -O 2048` — VID header in
//!   the second page, one autoresize volume.
//!
//! Hand-built on top of those, because no userspace tool writes them:
//! erased and damaged eraseblocks, lost volume-table copies, competing
//! copies of one LEB (sequence numbers, `copy_flag`, data CRC), fastmap
//! eraseblocks, a leading gap, and an EC header as volume content.

#![cfg(all(feature = "ubi", feature = "zstd"))]

use fstool::Error;
use fstool::block::ubi::{self, Options, Ubi, VolumeKind};
use fstool::block::{BlockDevice, MemoryBackend};
use fstool::compression::{Algo, decompress};
use std::io::{Read, Seek, SeekFrom};

const NAND: &[u8] = include_bytes!("ubi_nand.img.zst");
const NOR: &[u8] = include_bytes!("ubi_nor.img.zst");
const PAGE_2K: &[u8] = include_bytes!("ubi_2k.img.zst");

const PEB: usize = 16384;
const VID: usize = 256;
const DATA: usize = 512;
const LEB: usize = PEB - DATA;
const LAYOUT_VOLUME: u32 = 0x7fff_efff;

fn image(zst: &[u8]) -> Vec<u8> {
    decompress(Algo::Zstd, zst, 16 << 20).unwrap()
}

fn dev(bytes: Vec<u8>) -> Box<dyn BlockDevice> {
    Box::new(MemoryBackend::from_bytes(bytes))
}

/// The generator of the fixture scripts: x = x * 69069 + 1 (mod 2^32).
fn lcg(n: usize, mut s: u32) -> Vec<u8> {
    (0..n)
        .map(|_| {
            s = s.wrapping_mul(69069).wrapping_add(1);
            (s >> 16) as u8
        })
        .collect()
}

fn crc(data: &[u8]) -> u32 {
    !fstool::crc::crc32(data)
}

fn be32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(buf[off..off + 4].try_into().unwrap())
}

fn put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

/// Recompute the CRC of the 64-byte header at `off`.
fn fix_header(img: &mut [u8], off: usize) {
    let sum = crc(&img[off..off + 60]);
    put32(img, off + 60, sum);
}

/// Eraseblocks whose VID header names `(vol_id, lnum)`.
fn pebs_of(img: &[u8], vol_id: u32, lnum: u32) -> Vec<usize> {
    (0..img.len() / PEB)
        .filter(|p| {
            let v = p * PEB + VID;
            &img[v..v + 4] == b"UBI!" && be32(img, v + 8) == vol_id && be32(img, v + 12) == lnum
        })
        .collect()
}

/// Append a copy of eraseblock `peb` with a new sequence number and
/// return its index.
fn clone_peb(img: &mut Vec<u8>, peb: usize, sqnum: u64) -> usize {
    let copy = img[peb * PEB..(peb + 1) * PEB].to_vec();
    let new = img.len() / PEB;
    img.extend_from_slice(&copy);
    img[new * PEB + VID + 40..new * PEB + VID + 48].copy_from_slice(&sqnum.to_be_bytes());
    fix_header(img, new * PEB + VID);
    new
}

fn read_all(vol: &mut ubi::Volume) -> Vec<u8> {
    let mut out = Vec::new();
    vol.seek(SeekFrom::Start(0)).unwrap();
    vol.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn nand_volumes_and_geometry() {
    let img = image(NAND);
    let mut raw = MemoryBackend::from_bytes(img.clone());
    assert!(ubi::probe(&mut raw).unwrap());
    let ubi = Ubi::open(dev(img.clone())).unwrap();
    let l = ubi.layout();
    assert_eq!(l.peb_size(), PEB as u64);
    assert_eq!(l.leb_size(), LEB as u32);
    assert_eq!(l.vid_hdr_offset(), VID as u32);
    assert_eq!(l.data_offset(), DATA as u32);
    assert_eq!(l.start_offset(), 0);
    assert_eq!(l.version(), 1);
    assert_eq!(l.image_seq(), 305419896);
    let stats = l.stats();
    assert_eq!(stats.pebs, (img.len() / PEB) as u64);
    assert_eq!(stats.used, stats.pebs);
    assert_eq!(
        (stats.free, stats.erased, stats.corrupt, stats.internal),
        (0, 0, 0, 0)
    );

    let vols = ubi.volumes();
    let summary: Vec<_> = vols
        .iter()
        .map(|v| (v.id, v.name.as_str(), v.kind))
        .collect();
    assert_eq!(
        summary,
        [
            (0, "rootfs", VolumeKind::Dynamic),
            (1, "kernel", VolumeKind::Static),
            (4, "aligned", VolumeKind::Static),
            (7, "second fs", VolumeKind::Dynamic),
            (9, "scratch", VolumeKind::Dynamic),
        ]
    );
    let rootfs = &vols[0];
    assert!(rootfs.autoresize);
    assert_eq!(rootfs.reserved_pebs, (600 * 1024u32).div_ceil(LEB as u32));
    assert_eq!(rootfs.size, u64::from(rootfs.reserved_pebs) * LEB as u64);
    assert_eq!((rootfs.alignment, rootfs.data_pad), (1, 0));
    assert!(rootfs.mapped_lebs > 0 && rootfs.mapped_lebs < rootfs.reserved_pebs);

    let kernel = &vols[1];
    assert_eq!(
        (kernel.size, kernel.used_ebs, kernel.reserved_pebs),
        (40000, 3, 3)
    );
    assert!(!kernel.autoresize && !kernel.skip_crc_check && !kernel.update_marker);

    let aligned = &vols[2];
    assert_eq!((aligned.alignment, aligned.data_pad), (1000, 872));
    assert_eq!((aligned.leb_size, aligned.size), (15000, 5000));

    let scratch = &vols[4];
    assert_eq!(scratch.reserved_pebs, (64 * 1024u32).div_ceil(LEB as u32));
    assert_eq!(scratch.mapped_lebs, 0);

    // Static volumes hold exactly the bytes ubinize was given.
    let mut k = ubi.volume(1).unwrap();
    assert_eq!(k.total_size(), 40000);
    assert_eq!(k.info().name, "kernel");
    assert_eq!(read_all(&mut k), lcg(40000, 3));
    let mut a = ubi.volume_by_name("aligned").unwrap();
    assert_eq!(read_all(&mut a), lcg(5000, 4));

    // Random access across LEB boundaries, while another volume is open.
    let want = lcg(40000, 3);
    let mut buf = vec![0u8; 9000];
    k.read_at(LEB as u64 - 4000, &mut buf).unwrap();
    assert_eq!(buf, want[LEB - 4000..LEB + 5000]);
    k.seek(SeekFrom::End(-10)).unwrap();
    let mut tail = Vec::new();
    k.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, want[39990..]);
    assert!(matches!(
        k.read_at(39999, &mut [0u8; 2]),
        Err(Error::OutOfBounds { .. })
    ));

    // A dynamic volume without content reads as erased flash, and so do
    // the unmapped LEBs past the UBIFS image.
    let mut s = ubi.volume(9).unwrap();
    assert!(read_all(&mut s).iter().all(|&b| b == 0xff));
    let mut r = ubi.volume(0).unwrap();
    let mut sb = [0u8; 4];
    r.read_at(0, &mut sb).unwrap();
    assert_eq!(sb, [0x31, 0x18, 0x10, 0x06]);
    let mut last = vec![0u8; LEB];
    r.read_at(r.total_size() - LEB as u64, &mut last).unwrap();
    assert!(last.iter().all(|&b| b == 0xff));

    // The module-level `open` is the lowest-numbered volume.
    let first = ubi::open(dev(img)).unwrap();
    assert_eq!(first.info().id, 0);
    assert!(ubi.volume(2).is_err());
    assert!(ubi.volume_by_name("nope").is_err());
}

#[test]
fn nor_and_page_geometries() {
    let ubi = Ubi::open(dev(image(NOR))).unwrap();
    let l = ubi.layout();
    assert_eq!(
        (l.peb_size(), l.vid_hdr_offset(), l.data_offset()),
        (65536, 64, 128)
    );
    assert_eq!(l.leb_size(), 65408);
    assert_eq!(l.image_seq(), 1);
    let names: Vec<_> = ubi
        .volumes()
        .iter()
        .map(|v| (v.id, v.name.clone()))
        .collect();
    assert_eq!(names, [(2, "nor-fs".to_string()), (3, "blob".to_string())]);
    assert_eq!(read_all(&mut ubi.volume(3).unwrap()), lcg(5000, 4));
    assert_eq!(ubi.volumes()[0].size, 1024 * 1024 / 65408 * 65408 + 65408);

    let ubi = Ubi::open(dev(image(PAGE_2K))).unwrap();
    let l = ubi.layout();
    assert_eq!(
        (l.peb_size(), l.vid_hdr_offset(), l.data_offset()),
        (131072, 2048, 4096)
    );
    let v = &ubi.volumes()[0];
    assert_eq!((v.id, v.name.as_str(), v.autoresize), (0, "fs", true));
    let mut vol = ubi.volume(0).unwrap();
    let mut magic = [0u8; 4];
    vol.read_at(0, &mut magic).unwrap();
    assert_eq!(magic, [0x31, 0x18, 0x10, 0x06]);

    // An explicit eraseblock size gives the same result; a wrong one
    // cannot place the headers.
    let explicit = Ubi::open_with(
        dev(image(PAGE_2K)),
        Options {
            peb_size: Some(131072),
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!(explicit.volumes(), ubi.volumes());
    assert!(
        Ubi::open_with(
            dev(image(PAGE_2K)),
            Options {
                peb_size: Some(0),
                ..Options::default()
            },
        )
        .is_err()
    );
}

#[test]
fn erased_and_damaged_eraseblocks() {
    let base = image(NAND);
    let kernel = lcg(40000, 3);

    // First eraseblock erased: the second volume-table copy serves, and
    // the probe still finds the image.
    let mut img = base.clone();
    img[..PEB].fill(0xff);
    assert!(ubi::probe(&mut MemoryBackend::from_bytes(img.clone())).unwrap());
    let ubi = Ubi::open(dev(img)).unwrap();
    assert_eq!(ubi.layout().peb_size(), PEB as u64);
    assert_eq!(ubi.layout().stats().erased, 1);
    assert_eq!(ubi.volumes().len(), 5);
    assert_eq!(read_all(&mut ubi.volume(1).unwrap()), kernel);

    // A damaged record in the first copy: the second copy is whole.
    let mut img = base.clone();
    let vtbl0 = pebs_of(&img, LAYOUT_VOLUME, 0)[0] * PEB + DATA;
    img[vtbl0 + 172 + 20] ^= 0x55;
    let ubi = Ubi::open(dev(img.clone())).unwrap();
    assert_eq!(ubi.volumes()[1].name, "kernel");
    // Different records damaged in each copy: every record survives in one.
    let vtbl1 = pebs_of(&img, LAYOUT_VOLUME, 1)[0] * PEB + DATA;
    img[vtbl1 + 4 * 172 + 20] ^= 0x55;
    let ubi = Ubi::open(dev(img.clone())).unwrap();
    let names: Vec<_> = ubi.volumes().iter().map(|v| v.name.as_str()).collect();
    assert_eq!(
        names,
        ["rootfs", "kernel", "aligned", "second fs", "scratch"]
    );
    // The same record damaged in both: that volume is gone, the rest stay.
    img[vtbl0 + 4 * 172 + 20] ^= 0x55;
    let ubi = Ubi::open(dev(img)).unwrap();
    let ids: Vec<_> = ubi.volumes().iter().map(|v| v.id).collect();
    assert_eq!(ids, [0, 1, 7, 9]);

    // No volume table at all: volumes come from the VID headers, with
    // their ids, types and extents but without names. The contentless
    // volume leaves no trace.
    let mut img = base.clone();
    for lnum in 0..2 {
        let p = pebs_of(&img, LAYOUT_VOLUME, lnum)[0];
        img[p * PEB + VID] = 0;
    }
    let ubi = Ubi::open(dev(img)).unwrap();
    assert_eq!(ubi.layout().stats().corrupt, 2);
    let found: Vec<_> = ubi
        .volumes()
        .iter()
        .map(|v| (v.id, v.name.as_str(), v.kind))
        .collect();
    assert_eq!(
        found,
        [
            (0, "volume-0", VolumeKind::Dynamic),
            (1, "volume-1", VolumeKind::Static),
            (4, "volume-4", VolumeKind::Static),
            (7, "volume-7", VolumeKind::Dynamic),
        ]
    );
    assert_eq!(read_all(&mut ubi.volume(1).unwrap()), kernel);
    assert_eq!(ubi.volumes()[2].data_pad, 872);
    assert_eq!(read_all(&mut ubi.volume(4).unwrap()), lcg(5000, 4));

    // A damaged EC header does not cost the eraseblock's data; a damaged
    // VID header does.
    let mut img = base.clone();
    let p = pebs_of(&img, 1, 1)[0];
    img[p * PEB + 8] ^= 1;
    let ubi = Ubi::open(dev(img.clone())).unwrap();
    assert_eq!(read_all(&mut ubi.volume(1).unwrap()), kernel);
    img[p * PEB + VID + 20] ^= 1;
    let ubi = Ubi::open(dev(img)).unwrap();
    assert_eq!(ubi.layout().stats().corrupt, 1);
    let mut k = ubi.volume(1).unwrap();
    let mut buf = vec![0u8; 100];
    k.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, kernel[..100]);
    assert!(k.read_at(LEB as u64, &mut buf).is_err());

    // An eraseblock with an EC header only is free space.
    let mut img = base.clone();
    let p = pebs_of(&img, 1, 2)[0];
    img[p * PEB + 64..(p + 1) * PEB].fill(0xff);
    let ubi = Ubi::open(dev(img)).unwrap();
    assert_eq!(ubi.layout().stats().free, 1);

    // Truncated in the middle of the last eraseblock.
    let mut img = base.clone();
    img.truncate(img.len() - PEB / 2);
    let ubi = Ubi::open(dev(img)).unwrap();
    assert_eq!(ubi.volumes().len(), 5);
}

#[test]
fn static_data_crc_is_checked() {
    let mut img = image(NAND);
    let p = pebs_of(&img, 1, 1)[0];
    img[p * PEB + DATA + 77] ^= 0x80;
    let ubi = Ubi::open(dev(img.clone())).unwrap();
    let mut k = ubi.volume(1).unwrap();
    let mut buf = vec![0u8; 16];
    k.read_at(0, &mut buf).unwrap();
    let err = k.read_at(LEB as u64 + 100, &mut buf).unwrap_err();
    assert!(err.to_string().contains("CRC"), "{err}");

    let lenient = Ubi::open_with(
        dev(img.clone()),
        Options {
            verify_static_crc: false,
            ..Options::default()
        },
    )
    .unwrap();
    let mut got = read_all(&mut lenient.volume(1).unwrap());
    got[LEB + 77] ^= 0x80;
    assert_eq!(got, lcg(40000, 3));

    // The volume's own "skip the check" flag has the same effect.
    for lnum in 0..2 {
        let rec = pebs_of(&img, LAYOUT_VOLUME, lnum)[0] * PEB + DATA + 172;
        img[rec + 144] |= 2;
        let sum = crc(&img[rec..rec + 168]);
        put32(&mut img, rec + 168, sum);
    }
    let ubi = Ubi::open(dev(img)).unwrap();
    assert!(ubi.volumes()[1].skip_crc_check);
    assert_eq!(read_all(&mut ubi.volume(1).unwrap()).len(), 40000);
}

#[test]
fn newest_copy_of_a_leb_wins() {
    let base = image(NAND);
    let kernel = lcg(40000, 3);
    let old = pebs_of(&base, 1, 1)[0];
    let patched = |copy_flag: bool, good_crc: bool, sqnum: u64| {
        let mut img = base.clone();
        let new = clone_peb(&mut img, old, sqnum);
        let data = new * PEB + DATA;
        img[data..data + 4].copy_from_slice(b"NEW!");
        let vid = new * PEB + VID;
        img[vid + 6] = u8::from(copy_flag);
        let size = be32(&img, vid + 20) as usize;
        let sum = crc(&img[data..data + size]) ^ u32::from(!good_crc);
        put32(&mut img, vid + 32, sum);
        fix_header(&mut img, vid);
        let ubi = Ubi::open(dev(img)).unwrap();
        assert_eq!(ubi.layout().stats().superseded, 1);
        let mut head = [0u8; 4];
        ubi.volume(1)
            .unwrap()
            .read_at(LEB as u64, &mut head)
            .unwrap();
        head
    };
    let old_head: [u8; 4] = kernel[LEB..LEB + 4].try_into().unwrap();
    // Higher sequence number: the new eraseblock is the LEB.
    assert_eq!(&patched(false, true, 9), b"NEW!");
    // Not higher (ubinize writes 0 everywhere): the first one stays.
    assert_eq!(patched(false, true, 0), old_head);
    // A finished wear-levelling copy counts, an unfinished one does not.
    assert_eq!(&patched(true, true, 9), b"NEW!");
    assert_eq!(patched(true, false, 9), old_head);

    // The same for a dynamic volume, where the older eraseblock comes
    // later in the image.
    let p = pebs_of(&base, 0, 0)[0];
    let mut img = base.clone();
    let stale = clone_peb(&mut img, p, 0);
    img[stale * PEB + DATA..stale * PEB + DATA + 4].copy_from_slice(b"OLD!");
    img[p * PEB + VID + 40..p * PEB + VID + 48].copy_from_slice(&5u64.to_be_bytes());
    fix_header(&mut img, p * PEB + VID);
    let ubi = Ubi::open(dev(img)).unwrap();
    let mut head = [0u8; 4];
    ubi.volume(0).unwrap().read_at(0, &mut head).unwrap();
    assert_eq!(head, [0x31, 0x18, 0x10, 0x06]);
}

#[test]
fn fastmap_and_foreign_content_are_ignored() {
    let base = image(NAND);
    // Fastmap superblock and data eraseblocks (internal volumes
    // 0x7ffff000 and 0x7ffff001) are skipped: the full scan replaces them.
    let mut img = base.clone();
    for (i, vol_id) in [0x7fff_f000u32, 0x7fff_f001].into_iter().enumerate() {
        let new = clone_peb(&mut img, 2, 100 + i as u64);
        let vid = new * PEB + VID;
        put32(&mut img, vid + 8, vol_id);
        put32(&mut img, vid + 12, 0);
        fix_header(&mut img, vid);
        img[new * PEB + DATA..new * PEB + DATA + 4].copy_from_slice(&[0xfa, 0x37, 0x0e, 0xd1]);
    }
    let ubi = Ubi::open(dev(img)).unwrap();
    assert_eq!(ubi.layout().stats().internal, 2);
    assert_eq!(ubi.volumes().len(), 5);
    assert_eq!(read_all(&mut ubi.volume(1).unwrap()), lcg(40000, 3));

    // An EC header inside volume content (a nested UBI image) does not
    // mislead the eraseblock-size detection.
    let mut img = base.clone();
    let header = img[..64].to_vec();
    img[4096..4160].copy_from_slice(&header);
    let ubi = Ubi::open(dev(img)).unwrap();
    assert_eq!(ubi.layout().peb_size(), PEB as u64);
    assert_eq!(ubi.volumes().len(), 5);

    // Bytes before the first eraseblock (a vendor header): the image is
    // found where it starts.
    let mut img = vec![0u8; 3000];
    img.extend_from_slice(&base);
    assert!(!ubi::probe(&mut MemoryBackend::from_bytes(img.clone())).unwrap());
    let ubi = Ubi::open(dev(img)).unwrap();
    assert_eq!(ubi.layout().start_offset(), 3000);
    assert_eq!(read_all(&mut ubi.volume(1).unwrap()), lcg(40000, 3));

    // Foreign data is not UBI.
    let mut junk = MemoryBackend::from_bytes(vec![0x5au8; 70000]);
    assert!(!ubi::probe(&mut junk).unwrap());
    assert!(Ubi::open(dev(vec![0x5au8; 70000])).is_err());
    assert!(!ubi::probe(&mut MemoryBackend::from_bytes(vec![0xff; 10])).unwrap());
    assert!(Ubi::open(dev(Vec::new())).is_err());
}

/// Open and read everything; errors are fine, panics are not.
fn exercise(bytes: Vec<u8>) {
    let _ = ubi::probe(&mut MemoryBackend::from_bytes(bytes.clone()));
    let Ok(ubi) = Ubi::open(dev(bytes)) else {
        return;
    };
    for v in ubi.volumes().to_vec() {
        let Ok(mut vol) = ubi.volume(v.id) else {
            continue;
        };
        let mut buf = vec![0u8; 4096];
        let mut off = 0;
        // Bounded: a damaged table may declare a huge volume.
        while off < vol.total_size().min(1 << 20) {
            let n = (vol.total_size() - off).min(4096) as usize;
            let _ = vol.read_at(off, &mut buf[..n]);
            off += 4096;
        }
    }
}

#[test]
fn truncated_images_never_panic() {
    let img = image(NAND);
    for len in (0..img.len()).step_by(1777) {
        exercise(img[..len].to_vec());
    }
    for len in [
        1,
        63,
        64,
        65,
        255,
        256,
        319,
        320,
        511,
        512,
        513,
        PEB - 1,
        PEB,
        PEB + 1,
    ] {
        exercise(img[..len].to_vec());
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    let img = image(NAND);
    let pebs = img.len() / PEB;
    // Every byte of the EC and VID headers of a few eraseblocks and of
    // the first volume-table records, with the header CRC repaired so the
    // damaged field is actually used.
    for peb in [0, 1, 2, pebs / 2, pebs - 1] {
        for hdr in [0, VID] {
            for i in 0..60 {
                for v in [0xff, 0x01] {
                    let mut m = img.clone();
                    let at = peb * PEB + hdr + i;
                    if m[at] == v {
                        continue;
                    }
                    m[at] = v;
                    exercise(m.clone());
                    fix_header(&mut m, peb * PEB + hdr);
                    exercise(m);
                }
            }
        }
    }
    for copy in 0..2 {
        let vtbl = pebs_of(&img, LAYOUT_VOLUME, copy)[0] * PEB + DATA;
        for rec in [0, 1, 4] {
            for i in (0..168).step_by(3) {
                for v in [0x00, 0xff, 0x7f] {
                    let mut m = img.clone();
                    let at = vtbl + rec * 172 + i;
                    if m[at] == v {
                        continue;
                    }
                    m[at] = v;
                    let sum = crc(&m[vtbl + rec * 172..vtbl + rec * 172 + 168]);
                    put32(&mut m, vtbl + rec * 172 + 168, sum);
                    exercise(m);
                }
            }
        }
    }
}
