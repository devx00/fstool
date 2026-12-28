//! VMDK reader against images made by the reference tools.
//!
//! Tools: qemu-img / qemu-io 11.1.3 (Homebrew), vmware-vdiskmanager
//! build 20486664 and ovftool 4.5.0 build 20424264 (VMware Fusion Tech
//! Preview). All of them only write ordinary files.
//!
//! Source data (`source()` / `big_source_regions()` below reproduce it):
//! guest byte `o` lies in the 16-byte cell `o / 16`, which holds
//! `"%015x\n" % (o / 16)`; everything outside the listed regions is zero.
//!
//! ```text
//! src.raw  40 MiB, regions (0,70000) (1M-3000,6000) (32M-8192,16384) (40M-5000,5000)
//! big.raw  2056 MiB, regions (0,4096) (2048M-70000,140000) (2056M-4096,4096)
//!
//! for sf in monolithicSparse monolithicFlat twoGbMaxExtentSparse \
//!           twoGbMaxExtentFlat streamOptimized; do
//!   qemu-img convert -f raw -O vmdk -o subformat=$sf src.raw q_$sf.vmdk; done
//! for t in 0 1 2 3 4 5; do
//!   vmware-vdiskmanager -r q_monolithicSparse.vmdk -t $t v_t$t.vmdk; done
//! qemu-img convert -f raw -O vmdk -o subformat=twoGbMaxExtentSparse big.raw qbig_sparse.vmdk
//! qemu-img convert -f raw -O vmdk -o subformat=twoGbMaxExtentFlat   big.raw qbig_flat.vmdk
//! vmware-vdiskmanager -r qbig_sparse.vmdk -t 1 vbig_t1.vmdk
//!
//! # GD-at-end stream with footer: v_t0.vmdk as disk.vmdk of a minimal vm.vmx
//! ovftool vm.vmx out.ovf            # out-disk1.vmdk -> ovf_stream.vmdk
//!
//! # snapshot chain (chain0.vmdk is a copy of q_monolithicSparse.vmdk)
//! qemu-img create -f vmdk -o backing_file=chain0.vmdk,backing_fmt=vmdk,\
//!   zeroed_grain=on,subformat=monolithicSparse chain1.vmdk
//! qemu-io -f vmdk -c "write -P 0x11 4096 8192" -c "write -P 0x22 5242880 100000" \
//!   -c "write -z 983040 65536" chain1.vmdk
//! qemu-img create -f vmdk -o backing_file=chain1.vmdk,backing_fmt=vmdk,\
//!   subformat=twoGbMaxExtentSparse chain2.vmdk
//! qemu-io -f vmdk -c "write -P 0x33 33554332 200" -c "write -P 0x44 6000 1000" chain2.vmdk
//! ```
//!
//! The flat extents the tools wrote (`*-flat.vmdk`, `*-f001.vmdk`) are
//! byte-identical to the source (`cmp`), so the tests write them from
//! `source()` instead of committing five copies; the two extents of
//! `qbig_flat.vmdk` are recreated as sparse files the same way.
//!
//! Hand-made by `tests/vmdk_make_fixtures.py` (which also writes the
//! source data), because no obtainable tool writes them: `hand_cowd*`
//! (ESX `vmfsSparse` redo log, COWD) and `hand_se*` (`seSparse`), both
//! snapshots of the vdiskmanager `vmfs` disk `v_t4.vmdk`. `qemu-img
//! convert -f vmdk -O raw` of each produced exactly the bytes expected
//! here. (qemu rejects vdiskmanager's `VMFS "…" 0` extent line, so that
//! check ran against a copy of `v_t4.vmdk` without the trailing `0`.)

#![cfg(all(feature = "vmdk", feature = "gzip"))]

use fstool::Result;
use fstool::block::vmdk::{self, VmdkOptions, VmdkParts};
use fstool::block::{BlockDevice, MemoryBackend, VmdkBackend};
use fstool::compression::{Algo, decompress};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const M: u64 = 1 << 20;
const SIZE: u64 = 40 * M;

/// A committed fixture, stored as is or gzip-compressed.
fn fixture(name: &str) -> Vec<u8> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    match fs::read(base.join(format!("vmdk_{name}"))) {
        Ok(data) => data,
        Err(_) => {
            let packed = fs::read(base.join(format!("vmdk_{name}.gz"))).unwrap();
            decompress(Algo::Gzip, &packed, 8 << 20).unwrap()
        }
    }
}

fn stage(dir: &Path, names: &[&str]) {
    for name in names {
        fs::write(dir.join(name), fixture(name)).unwrap();
    }
}

fn pattern(offset: u64, out: &mut [u8]) {
    for (i, b) in out.iter_mut().enumerate() {
        let o = offset + i as u64;
        *b = format!("{:015x}\n", o / 16).as_bytes()[(o % 16) as usize];
    }
}

/// `len` bytes at `offset` of a disk that holds the pattern in `regions`.
fn expected(regions: &[(u64, u64)], offset: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    for &(start, n) in regions {
        let from = start.max(offset);
        let to = (start + n).min(offset + len as u64);
        if from < to {
            pattern(
                from,
                &mut out[(from - offset) as usize..(to - offset) as usize],
            );
        }
    }
    out
}

const REGIONS: [(u64, u64); 4] = [
    (0, 70000),
    (M - 3000, 6000),
    (32 * M - 8192, 16384),
    (40 * M - 5000, 5000),
];

fn source() -> Vec<u8> {
    expected(&REGIONS, 0, SIZE as usize)
}

fn read_all(dev: &mut dyn BlockDevice) -> Vec<u8> {
    let mut out = vec![0; dev.total_size() as usize];
    dev.read_at(0, &mut out).unwrap();
    out
}

fn mem(bytes: Vec<u8>) -> Box<dyn BlockDevice> {
    Box::new(MemoryBackend::from_bytes(bytes))
}

/// Compare without printing 40 MiB on failure.
fn same(got: &[u8], want: &[u8], what: &str) {
    assert_eq!(got.len(), want.len(), "{what}: size");
    if let Some(at) = got.iter().zip(want).position(|(a, b)| a != b) {
        panic!("{what}: first difference at byte {at}");
    }
}

#[test]
fn every_hosted_flat_and_stream_type_matches_the_source() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = source();
    // (image, compressed fixtures, flat extents written from the source, createType)
    let cases: [(&str, &[&str], &[&str], &str); 12] = [
        ("q_monolithicSparse.vmdk", &[], &[], "monolithicSparse"),
        (
            "q_monolithicFlat.vmdk",
            &[],
            &["q_monolithicFlat-flat.vmdk"],
            "monolithicFlat",
        ),
        (
            "q_twoGbMaxExtentSparse.vmdk",
            &["q_twoGbMaxExtentSparse-s001.vmdk"],
            &[],
            "twoGbMaxExtentSparse",
        ),
        (
            "q_twoGbMaxExtentFlat.vmdk",
            &[],
            &["q_twoGbMaxExtentFlat-f001.vmdk"],
            "twoGbMaxExtentFlat",
        ),
        ("q_streamOptimized.vmdk", &[], &[], "streamOptimized"),
        ("v_t0.vmdk", &[], &[], "monolithicSparse"),
        (
            "v_t1.vmdk",
            &["v_t1-s001.vmdk"],
            &[],
            "twoGbMaxExtentSparse",
        ),
        ("v_t2.vmdk", &[], &["v_t2-flat.vmdk"], "monolithicFlat"),
        ("v_t3.vmdk", &[], &["v_t3-f001.vmdk"], "twoGbMaxExtentFlat"),
        ("v_t4.vmdk", &[], &["v_t4-flat.vmdk"], "vmfs"),
        ("v_t5.vmdk", &[], &[], "streamOptimized"),
        ("ovf_stream.vmdk", &[], &[], "streamOptimized"),
    ];
    for (image, packed, flat, create_type) in cases {
        stage(dir.path(), &[image]);
        stage(dir.path(), packed);
        for name in flat {
            fs::write(dir.path().join(name), &src)?;
        }
        let path = dir.path().join(image);
        assert!(VmdkBackend::probe(&path)?, "{image}");
        let mut disk = VmdkBackend::open_read_only(&path)?;
        assert_eq!(disk.total_size(), SIZE, "{image}");
        assert_eq!(disk.block_size(), 512);
        assert_eq!(disk.create_type(), create_type, "{image}");
        assert_eq!(disk.parent_cid(), None);
        same(&read_all(&mut disk), &src, image);

        // The streaming interface, in pieces that straddle grains.
        let mut piece = vec![0; 70001];
        disk.seek(SeekFrom::Start(M - 40000))?;
        disk.read_exact(&mut piece)?;
        same(&piece, &src[(M - 40000) as usize..][..70001], image);
        disk.seek(SeekFrom::End(-100))?;
        let mut tail = Vec::new();
        disk.read_to_end(&mut tail)?;
        same(&tail, &src[src.len() - 100..], image);
        assert!(disk.read_at(SIZE - 1, &mut [0; 2]).is_err());
        assert!(disk.write_all(b"x").is_err());
    }
    Ok(())
}

const BIG: u64 = 2056 * M;
const BIG_REGIONS: [(u64, u64); 3] = [
    (0, 4096),
    (2048 * M - 70000, 140000),
    (2056 * M - 4096, 4096),
];

fn check_big(disk: &mut VmdkBackend, what: &str) -> Result<()> {
    assert_eq!(disk.total_size(), BIG, "{what}");
    // Around every region, the 2 GiB extent boundary included, and holes.
    for (offset, len) in [
        (0, 70000),
        (1024 * M - 5, 4096),
        (2048 * M - 140000, 280000),
        (2052 * M, 65536),
        (BIG - 70000, 70000),
    ] {
        let mut got = vec![0; len];
        disk.read_at(offset, &mut got)?;
        same(&got, &expected(&BIG_REGIONS, offset, len), what);
    }
    Ok(())
}

#[test]
fn split_extents_across_two_gib() -> Result<()> {
    let dir = tempfile::tempdir()?;
    stage(
        dir.path(),
        &[
            "qbig_sparse.vmdk",
            "qbig_sparse-s001.vmdk",
            "qbig_sparse-s002.vmdk",
            "vbig_t1.vmdk",
            "vbig_t1-s001.vmdk",
            "qbig_flat.vmdk",
        ],
    );
    let mut disk = VmdkBackend::open_read_only(dir.path().join("qbig_sparse.vmdk"))?;
    check_big(&mut disk, "qemu twoGbMaxExtentSparse, two extents")?;
    let mut disk = VmdkBackend::open_read_only(dir.path().join("vbig_t1.vmdk"))?;
    check_big(&mut disk, "vdiskmanager type 1")?;

    // The two flat extents as qemu-img laid them out: 2 GiB, then 8 MiB.
    let split = 2048 * M;
    for (name, start, len) in [
        ("qbig_flat-f001.vmdk", 0, split),
        ("qbig_flat-f002.vmdk", split, BIG - split),
    ] {
        let mut file = fs::File::create(dir.path().join(name))?;
        file.set_len(len)?;
        for (from, n) in BIG_REGIONS {
            let lo = from.max(start);
            let hi = (from + n).min(start + len);
            if lo < hi {
                file.seek(SeekFrom::Start(lo - start))?;
                file.write_all(&expected(&BIG_REGIONS, lo, (hi - lo) as usize))?;
            }
        }
    }
    let mut disk = VmdkBackend::open_read_only(dir.path().join("qbig_flat.vmdk"))?;
    assert_eq!(disk.create_type(), "twoGbMaxExtentFlat");
    check_big(&mut disk, "qemu twoGbMaxExtentFlat, two extents")?;

    // A flat extent shorter than the descriptor says is refused.
    fs::File::options()
        .write(true)
        .open(dir.path().join("qbig_flat-f002.vmdk"))?
        .set_len(BIG - split - 512)?;
    assert!(VmdkBackend::open_read_only(dir.path().join("qbig_flat.vmdk")).is_err());
    Ok(())
}

fn fill(disk: &mut [u8], offset: usize, len: usize, byte: u8) {
    disk[offset..offset + len].fill(byte);
}

/// What the two snapshots of the chain leave visible.
fn chain_expected() -> (Vec<u8>, Vec<u8>) {
    let mut one = source();
    fill(&mut one, 4096, 8192, 0x11);
    fill(&mut one, 5242880, 100000, 0x22);
    fill(&mut one, 983040, 65536, 0);
    let mut two = one.clone();
    fill(&mut two, 33554332, 200, 0x33);
    fill(&mut two, 6000, 1000, 0x44);
    (one, two)
}

#[test]
fn snapshot_chain_with_cid_checks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    stage(
        dir.path(),
        &["chain1.vmdk", "chain2.vmdk", "chain2-s001.vmdk"],
    );
    let base = fixture("q_monolithicSparse.vmdk");
    fs::write(dir.path().join("chain0.vmdk"), &base)?;
    let (one, two) = chain_expected();
    // The zeroed grain of chain1 hides data of the base.
    assert!(source()[983040..1048576].iter().any(|&b| b != 0));

    let mut mid = VmdkBackend::open_read_only(dir.path().join("chain1.vmdk"))?;
    assert_eq!(mid.cid(), 0x5d2c58a8);
    assert_eq!(mid.parent_cid(), Some(0x4f2a7215));
    same(&read_all(&mut mid), &one, "chain1");
    drop(mid);
    let mut top = VmdkBackend::open_read_only(dir.path().join("chain2.vmdk"))?;
    assert_eq!(top.parent_cid(), Some(0x5d2c58a8));
    same(&read_all(&mut top), &two, "chain2");
    drop(top);

    // A base modified after the snapshot (another CID) is refused unless
    // the caller accepts it.
    let at = base.windows(4).position(|w| w == b"CID=").unwrap() + 4;
    let mut changed = base.clone();
    changed[at] ^= 1;
    fs::write(dir.path().join("chain0.vmdk"), &changed)?;
    let err = VmdkBackend::open_read_only(dir.path().join("chain2.vmdk")).unwrap_err();
    assert!(err.to_string().contains("content ID"), "{err}");
    let lenient = VmdkOptions {
        ignore_cid_mismatch: true,
        ..Default::default()
    };
    let mut top = VmdkBackend::open_with(dir.path().join("chain2.vmdk"), &lenient)?;
    same(&read_all(&mut top), &two, "chain2, CID ignored");
    drop(top);

    // A missing parent is an error, not silently zeros.
    fs::remove_file(dir.path().join("chain0.vmdk"))?;
    assert!(VmdkBackend::open_read_only(dir.path().join("chain2.vmdk")).is_err());

    // A chain that names itself ends instead of recursing forever.
    let mut looped = fixture("chain1.vmdk");
    let hint = looped
        .windows(11)
        .position(|w| w == b"chain0.vmdk")
        .unwrap();
    looped[hint + 5] = b'1';
    fs::write(dir.path().join("chain1.vmdk"), looped)?;
    assert!(VmdkBackend::open_with(dir.path().join("chain1.vmdk"), &lenient).is_err());
    Ok(())
}

fn redo_expected() -> (Vec<u8>, Vec<u8>) {
    let mut cowd = source();
    fill(&mut cowd, 10 * 512, 3 * 512, 0x55);
    fill(&mut cowd, (4096 * 5 + 7) * 512, 512, 0x66);
    fill(&mut cowd, 81919 * 512, 512, 0x77);
    let mut se = source();
    for (grain, byte) in [
        (1, 0x88),
        (2, 0),   // zeroed
        (3, 0),   // unmapped
        (255, 0), // zeroed
        (256, 0), // unmapped
        (4105, 0x99),
        (4106, 0xaa),
        (10239, 0xbb),
    ] {
        fill(&mut se, grain * 4096, 4096, byte);
    }
    (cowd, se)
}

#[test]
fn esx_redo_logs_over_a_vmfs_base() -> Result<()> {
    let dir = tempfile::tempdir()?;
    stage(
        dir.path(),
        &[
            "v_t4.vmdk",
            "hand_cowd.vmdk",
            "hand_cowd-delta.vmdk",
            "hand_se.vmdk",
            "hand_se-sesparse.vmdk",
        ],
    );
    fs::write(dir.path().join("v_t4-flat.vmdk"), source())?;
    let (cowd, se) = redo_expected();
    // Both overwrite, zero or unmap sectors the base has data in.
    assert!(source()[3 * 4096..4 * 4096].iter().any(|&b| b != 0));
    assert!(source()[256 * 4096..257 * 4096].iter().any(|&b| b != 0));

    let mut disk = VmdkBackend::open_read_only(dir.path().join("hand_cowd.vmdk"))?;
    assert_eq!(disk.create_type(), "vmfsSparse");
    same(&read_all(&mut disk), &cowd, "vmfsSparse");
    let mut disk = VmdkBackend::open_read_only(dir.path().join("hand_se.vmdk"))?;
    assert_eq!(disk.create_type(), "seSparse");
    same(&read_all(&mut disk), &se, "seSparse");

    // The bare redo logs open on their own: what they do not hold is zero.
    let mut bare = VmdkBackend::open_read_only(dir.path().join("hand_cowd-delta.vmdk"))?;
    assert_eq!((bare.total_size(), bare.create_type()), (SIZE, ""));
    let mut got = [0; 2048];
    bare.read_at(9 * 512, &mut got)?;
    assert_eq!(got[..512], [0; 512]);
    assert_eq!(got[512..], [0x55; 1536]);
    let mut bare = vmdk::open(mem(fixture("hand_se-sesparse.vmdk")))?;
    let mut got = [0; 8192];
    bare.read_at(0, &mut got)?;
    assert_eq!(got[..4096], [0; 4096]);
    assert_eq!(got[4096..], [0x88; 4096]);

    // A seSparse log with a pending journal is refused, and says why.
    let mut dirty = fixture("hand_se-sesparse.vmdk");
    dirty[512 + 24] = 1;
    let err = vmdk::open(mem(dirty)).unwrap_err();
    assert!(err.to_string().contains("journal"), "{err}");
    Ok(())
}

fn le32(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize
}

#[test]
fn damaged_metadata_falls_back_to_what_is_consistent() -> Result<()> {
    let src = source();
    let good = fixture("v_t0.vmdk");
    assert_eq!(le32(&good, 8) & 2, 2, "has a redundant grain directory");
    let (rgd, gd) = (le32(&good, 48) * 512, le32(&good, 56) * 512);

    // Not closed cleanly: read as it stands.
    let mut image = good.clone();
    image[72] = 1;
    same(&read_all(&mut vmdk::open(mem(image))?), &src, "unclean");

    // Primary directory offset destroyed.
    let mut image = good.clone();
    image[56..64].fill(0xee);
    same(&read_all(&mut vmdk::open(mem(image))?), &src, "no primary");

    // Primary directory entries point nowhere.
    let mut image = good.clone();
    image[gd..gd + 8].fill(0xff);
    same(&read_all(&mut vmdk::open(mem(image))?), &src, "bad entries");

    // The first primary grain table points past the end of the file.
    let mut image = good.clone();
    let table = le32(&good, gd) * 512;
    image[table..table + 2048].fill(0xfd);
    same(
        &read_all(&mut vmdk::open(mem(image.clone()))?),
        &src,
        "bad table",
    );

    // Both copies damaged: an error for the affected grains only.
    let backup = le32(&good, rgd) * 512;
    image[backup..backup + 2048].fill(0xfd);
    let mut disk = vmdk::open(mem(image))?;
    assert!(disk.read_at(0, &mut [0; 512]).is_err());
    let mut got = vec![0; 8192];
    disk.read_at(32 * M, &mut got)?;
    same(&got, &src[(32 * M) as usize..][..8192], "second table");

    // Neither directory in the file.
    let mut image = good.clone();
    image[48..64].fill(0xee);
    assert!(vmdk::open(mem(image)).is_err());

    // A stream that lost its footer and directory is indexed by its
    // grain markers; one cut in the middle keeps the grains before the cut.
    let stream = fixture("ovf_stream.vmdk");
    assert_eq!(stream[56..64], [0xff; 8], "directory at end");
    let directory = le32(&stream, stream.len() - 1024 + 56) * 512;
    let mut disk = vmdk::open(mem(stream[..directory - 512].to_vec()))?;
    same(&read_all(&mut disk), &src, "stream without directory");
    // (Byte 77824 starts the fifth grain, the first one near 32 MiB.)
    let mut disk = vmdk::open(mem(stream[..77824 + 700].to_vec()))?;
    let got = read_all(&mut disk);
    let kept = (2 * M) as usize;
    same(&got[..kept], &src[..kept], "cut stream");
    assert!(got[kept..].iter().all(|&b| b == 0));

    // A compressed grain whose marker names another sector is an error.
    let mut image = stream.clone();
    let first = le32(&stream, 64) * 512;
    assert_eq!(image[first..first + 8], [0; 8]);
    image[first] = 0x80;
    assert!(vmdk::open(mem(image))?.read_at(0, &mut [0; 512]).is_err());
    Ok(())
}

fn descriptor(create_type: &str, lines: &str) -> Vec<u8> {
    format!(
        "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n\
         createType=\"{create_type}\"\n\n# Extent description\n{lines}\n\
         ddb.adapterType = \"ide\"\n"
    )
    .into_bytes()
}

#[test]
fn extent_line_forms_and_raw_devices() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let data: Vec<u8> = (0..16 * 512).map(|i| (i / 512) as u8 + 1).collect();
    fs::write(dir.path().join("a b.img"), &data)?;
    fs::write(dir.path().join("sparse.vmdk"), fixture("v_t0.vmdk"))?;
    // Every access mode and type; hand-written, since no tool mixes them.
    let text = descriptor(
        "custom",
        "RW 4 FLAT \"a b.img\" 3\nRDONLY 2 FLAT \"a b.img\" 0\nNOACCESS 2 FLAT \"missing.img\" 0\n\
         RW 3 ZERO\nRW 2 VMFS \"a b.img\"\nRW 81920 SPARSE \"sparse.vmdk\"\nRDONLY 1 FLAT bare.img 15",
    );
    fs::write(dir.path().join("bare.img"), &data)?;
    fs::write(dir.path().join("disk.vmdk"), text)?;
    let mut disk = VmdkBackend::open_read_only(dir.path().join("disk.vmdk"))?;
    assert_eq!(disk.total_size(), (4 + 2 + 2 + 3 + 2 + 81920 + 1) * 512);
    let got = read_all(&mut disk);
    let sector = |n: usize| got[n * 512];
    assert_eq!([sector(0), sector(3)], [4, 7]);
    assert_eq!([sector(4), sector(5)], [1, 2]);
    assert_eq!(got[6 * 512..11 * 512], [0; 5 * 512]);
    assert_eq!([sector(11), sector(12)], [1, 2]);
    same(
        &got[13 * 512..][..SIZE as usize],
        &source(),
        "sparse extent",
    );
    assert_eq!(got[got.len() - 512..], [16; 512]);

    // Raw device mappings name host devices: refused by path, with a
    // message that says so; usable when the caller supplies the device.
    for (create_type, line) in [
        ("fullDevice", "RW 16 FLAT \"/dev/sda\" 0"),
        ("partitionedDevice", "RW 16 FLAT \"/dev/sda\" 0"),
        (
            "vmfsRaw",
            "RW 16 VMFSRAW \"/vmfs/devices/disks/vmhba0:0:0:0\"",
        ),
        ("vmfsRawDeviceMap", "RW 16 VMFSRDM \"disk-rdm.vmdk\""),
        (
            "vmfsPassthroughRawDeviceMap",
            "RW 16 VMFSRDM \"disk-rdmp.vmdk\"",
        ),
    ] {
        let text = descriptor(create_type, line);
        fs::write(dir.path().join("raw.vmdk"), &text)?;
        match VmdkBackend::open_read_only(dir.path().join("raw.vmdk")) {
            Err(fstool::Error::Unsupported(why)) => {
                assert!(
                    why.contains(create_type) && why.contains("raw host device"),
                    "{why}"
                )
            }
            other => panic!("{create_type}: {other:?}"),
        }
        let name = line.split('"').nth(1).unwrap();
        let parts = VmdkParts::new().extent(name, mem(data.clone()));
        let mut disk = VmdkBackend::open_parts(mem(text), parts, &Default::default())?;
        assert_eq!(read_all(&mut disk), data);
    }

    for bad in [
        "RW 4 FLAT \"absent.img\" 0",
        "RW 17 FLAT \"a b.img\" 0",
        "RW 4 FLAT \"a b.img\" 13",
        "RW 4 FLAT \"a b.img\" 36028797018963968",
        "RW 36028797018963968 ZERO\nRW 36028797018963968 ZERO",
        "RW 4 SPARSE \"a b.img\"",
        "RW 4 WEIRD \"a b.img\"",
    ] {
        fs::write(dir.path().join("bad.vmdk"), descriptor("custom", bad))?;
        assert!(
            VmdkBackend::open_read_only(dir.path().join("bad.vmdk")).is_err(),
            "{bad}"
        );
    }
    Ok(())
}

#[test]
fn a_descriptor_cannot_reach_outside_its_directory() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let inner = dir.path().join("image");
    fs::create_dir(&inner)?;
    let secret = dir.path().join("secret.img");
    fs::write(&secret, [0x5e; 4096])?;
    let outside = VmdkOptions {
        allow_outside_paths: true,
        ..Default::default()
    };
    let absolute = format!("RW 8 FLAT \"{}\" 0", secret.display());
    for line in ["RW 8 FLAT \"../secret.img\" 0", absolute.as_str()] {
        let path = inner.join("disk.vmdk");
        fs::write(&path, descriptor("monolithicFlat", line))?;
        assert!(VmdkBackend::open_read_only(&path).is_err(), "{line}");
        let mut disk = VmdkBackend::open_with(&path, &outside)?;
        assert_eq!(read_all(&mut disk), [0x5e; 4096]);
    }
    // The same goes for the parent of a snapshot.
    fs::write(
        dir.path().join("base.vmdk"),
        fixture("q_monolithicSparse.vmdk"),
    )?;
    let child = String::from_utf8(
        fixture("chain2.vmdk")
            .split(|&b| b == 0)
            .next()
            .unwrap()
            .to_vec(),
    )
    .unwrap()
    .replace("parentCID=5d2c58a8", "parentCID=4f2a7215")
    .replace("\"chain1.vmdk\"", "\"../base.vmdk\"");
    fs::write(inner.join("chain2.vmdk"), child)?;
    stage(&inner, &["chain2-s001.vmdk"]);
    assert!(VmdkBackend::open_read_only(inner.join("chain2.vmdk")).is_err());
    let mut disk = VmdkBackend::open_with(inner.join("chain2.vmdk"), &outside)?;
    assert_eq!(disk.total_size(), SIZE);
    let mut got = [0; 200];
    disk.read_at(33554332, &mut got)?;
    assert_eq!(got, [0x33; 200]);
    drop(disk);

    // A moved image keeps its files beside it: a stale path is looked up
    // by its last component, inside the directory.
    fs::write(inner.join("base.vmdk"), fixture("q_monolithicSparse.vmdk"))?;
    let mut disk = VmdkBackend::open_read_only(inner.join("chain2.vmdk"))?;
    disk.read_at(0, &mut got)?;
    assert_eq!(got[..], source()[..200]);
    fs::write(inner.join("secret.img"), [0x1d; 4096])?;
    let mut disk = VmdkBackend::open_read_only(inner.join("disk.vmdk"))?;
    assert_eq!(read_all(&mut disk), [0x1d; 4096]);
    drop(disk);

    // Links and non-files inside the directory do not open the door.
    #[cfg(unix)]
    {
        fs::remove_file(inner.join("secret.img"))?;
        std::os::unix::fs::symlink(&secret, inner.join("secret.img"))?;
        assert!(VmdkBackend::open_read_only(inner.join("disk.vmdk")).is_err());
        assert!(VmdkBackend::open_with(inner.join("disk.vmdk"), &outside).is_ok());
    }
    fs::write(
        inner.join("dir.vmdk"),
        descriptor("monolithicFlat", "RW 8 FLAT \".\" 0"),
    )?;
    assert!(VmdkBackend::open_read_only(inner.join("dir.vmdk")).is_err());
    Ok(())
}

#[test]
fn pieces_supplied_as_block_devices() -> Result<()> {
    let src = source();
    let (_, two) = chain_expected();
    let none = VmdkOptions::default();

    // The whole chain without a file system: base, snapshot, snapshot.
    let base = vmdk::open(mem(fixture("q_monolithicSparse.vmdk")))?;
    let mid = VmdkBackend::open_parts(
        mem(fixture("chain1.vmdk")),
        VmdkParts::new().parent(base),
        &none,
    )?;
    let parts = VmdkParts::new()
        .extent("chain2-s001.vmdk", mem(fixture("chain2-s001.vmdk")))
        .parent(mid);
    let mut top = VmdkBackend::open_parts(mem(fixture("chain2.vmdk")), parts, &none)?;
    same(&read_all(&mut top), &two, "chain from devices");

    // Extents are matched by the descriptor's name, or its last component.
    let parts = VmdkParts::new()
        .extent("unrelated.img", mem(vec![0; 512]))
        .extent(
            "/elsewhere/q_twoGbMaxExtentFlat-f001.vmdk",
            mem(src.clone()),
        );
    let mut flat =
        VmdkBackend::open_parts(mem(fixture("q_twoGbMaxExtentFlat.vmdk")), parts, &none)?;
    same(&read_all(&mut flat), &src, "flat from devices");

    // Missing pieces are reported, not guessed.
    let missing = |image: &str, parts: VmdkParts| {
        matches!(
            VmdkBackend::open_parts(mem(fixture(image)), parts, &none),
            Err(fstool::Error::InvalidArgument(_))
        )
    };
    assert!(missing("q_twoGbMaxExtentFlat.vmdk", VmdkParts::new()));
    assert!(missing("chain1.vmdk", VmdkParts::new()));
    assert!(matches!(
        vmdk::open(mem(fixture("v_t1.vmdk"))),
        Err(fstool::Error::InvalidArgument(_))
    ));
    // A parent with the wrong content ID.
    let wrong = vmdk::open(mem(fixture("q_streamOptimized.vmdk")))?;
    assert!(
        VmdkBackend::open_parts(
            mem(fixture("chain1.vmdk")),
            VmdkParts::new().parent(wrong),
            &none
        )
        .is_err()
    );

    // probe: every kind of first file, and nothing else.
    for name in [
        "q_monolithicSparse.vmdk",
        "q_streamOptimized.vmdk",
        "ovf_stream.vmdk",
        "q_monolithicFlat.vmdk",
        "v_t4.vmdk",
        "chain2.vmdk",
        "hand_cowd.vmdk",
        "hand_cowd-delta.vmdk",
        "hand_se-sesparse.vmdk",
        "qbig_sparse-s001.vmdk",
    ] {
        assert!(
            vmdk::probe(&mut MemoryBackend::from_bytes(fixture(name)))?,
            "{name}"
        );
    }
    for bytes in [
        vec![],
        vec![0; 7],
        vec![0; 4096],
        b"KDMV".to_vec(),
        b"KDMV\x09\0\0\0".repeat(64),
        b"COWD\x02\0\0\0".repeat(64),
        b"version=1\nnothing else of interest here\n".to_vec(),
        src[..4096].to_vec(),
    ] {
        assert!(!vmdk::probe(&mut MemoryBackend::from_bytes(bytes.clone()))?);
        assert!(vmdk::open(mem(bytes)).is_err());
    }
    Ok(())
}

/// Open a mutated image and read around; any outcome but a panic, a
/// hang or a runaway allocation is fine.
fn poke(image: Vec<u8>, parts: VmdkParts) {
    let options = VmdkOptions {
        ignore_cid_mismatch: true,
        ..Default::default()
    };
    let Ok(mut disk) = VmdkBackend::open_parts(mem(image), parts, &options) else {
        return;
    };
    let size = disk.total_size();
    let mut buf = vec![0; 70000];
    for offset in [
        0,
        M - 40000,
        5 * M,
        32 * M - 35000,
        size.saturating_sub(70000),
    ] {
        let n = size.saturating_sub(offset).min(buf.len() as u64) as usize;
        let _ = disk.read_at(offset, &mut buf[..n]);
    }
}

#[test]
fn truncated_and_corrupted_images_never_panic() {
    let src = source();
    let base = fixture("q_monolithicSparse.vmdk");
    // (image, extent fixtures, metadata ranges to corrupt: start, end, step)
    type Ranges = [(usize, usize, usize)];
    let cases: [(&str, &[&str], &Ranges); 8] = [
        (
            "v_t0.vmdk",
            &[],
            &[(0, 96, 1), (512, 1024, 5), (10752, 65536, 97)],
        ),
        (
            "q_streamOptimized.vmdk",
            &[],
            &[(0, 96, 1), (512, 1024, 7), (10752, 80000, 521)],
        ),
        // Header, first grains, then the tables, directory and footer.
        (
            "ovf_stream.vmdk",
            &[],
            &[(0, 96, 1), (65536, 65560, 1), (77824, 90112, 67)],
        ),
        (
            "hand_cowd-delta.vmdk",
            &[],
            &[(0, 40, 1), (2048, 2140, 1), (2560, 54272, 61)],
        ),
        (
            "hand_se-sesparse.vmdk",
            &[],
            &[
                (0, 208, 1),
                (512, 544, 1),
                (2097152, 2097200, 1),
                (3145728, 3247000, 499),
            ],
        ),
        ("hand_cowd.vmdk", &["hand_cowd-delta.vmdk"], &[(0, 240, 1)]),
        ("chain2.vmdk", &["chain2-s001.vmdk"], &[(0, 300, 1)]),
        ("q_twoGbMaxExtentFlat.vmdk", &[], &[(0, 300, 1)]),
    ];
    for (name, extents, ranges) in cases {
        let good = fixture(name);
        let held: Vec<_> = extents.iter().map(|e| (*e, fixture(e))).collect();
        let parts = || {
            let base = vmdk::open(mem(base.clone())).unwrap();
            let mut parts = VmdkParts::new()
                .extent("q_twoGbMaxExtentFlat-f001.vmdk", mem(src[..70000].to_vec()))
                .parent(base);
            for (name, bytes) in &held {
                parts = parts.extent(*name, mem(bytes.clone()));
            }
            parts
        };
        let no_parts = || VmdkParts::new();
        let parts: &dyn Fn() -> VmdkParts = if good.len() < 1024 { &parts } else { &no_parts };
        let cuts = (0..600)
            .step_by(29)
            .chain((1..64).map(|k| good.len() / 64 * k))
            .chain([good.len().saturating_sub(1), good.len().saturating_sub(513)]);
        for cut in cuts.filter(|&cut| cut < good.len()) {
            poke(good[..cut].to_vec(), parts());
        }
        for &(start, end, step) in ranges {
            for at in (start..end.min(good.len())).step_by(step) {
                for value in [good[at] ^ 0xff, good[at] ^ 0x01, 0x7f] {
                    let mut image = good.clone();
                    image[at] = value;
                    poke(image, parts());
                }
            }
        }
    }
    // The extent of a descriptor damaged instead of the descriptor.
    let extent = fixture("chain2-s001.vmdk");
    let top = fixture("chain2.vmdk");
    for at in (0..96).chain((512..extent.len()).step_by(4099)) {
        let mut bad = extent.clone();
        bad[at] ^= 0xff;
        let base = vmdk::open(mem(base.clone())).unwrap();
        let parts = VmdkParts::new()
            .extent("chain2-s001.vmdk", mem(bad))
            .parent(base);
        poke(top.clone(), parts);
    }
}
