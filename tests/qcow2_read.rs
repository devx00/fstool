//! Read support for the whole QCOW / qcow2 format, against images made
//! by qemu itself.
//!
//! Fixtures: `tests/qcow2_read_*.gz`, produced by
//! `tests/qcow2_read_fixtures.sh` (the exact commands are there) with
//!
//! - qemu-img / qemu-io / qemu-system-x86_64 11.1.3 (Homebrew, macOS) for
//!   everything except
//! - the LUKS variants that build's crypto backend lacks (serpent,
//!   twofish, cast5, CTR, aes-192, sha512, ripemd160), made with Debian
//!   trixie's qemu-utils 10.0.13 in a container.
//!
//! Nothing is hand-crafted except the *corrupt* bit, which is set on a
//! qemu-made image in memory (qemu only sets it when it detects damage),
//! and the overlay with an absolute backing path, which fstool's own
//! writer creates in a temporary directory (a committed fixture cannot
//! name a path that exists on every machine).
//!
//! Source data is [`pattern`], the same generator the script uses, so
//! every comparison is byte-for-byte against the raw source. When
//! `QCOW2_REF_DIR` names the script's `ref/` directory the reader is also
//! compared with `qemu-img convert -O raw` of each image.

#![cfg(all(feature = "qcow2", feature = "gzip"))]

use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use fstool::Error;
use fstool::block::qcow2::{self, ExternalPolicy, ExternalRole, Qcow2Options, Qcow2Reader};
use fstool::block::{BlockDevice, MemoryBackend, Qcow2Backend};

const K: usize = 1024;

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/qcow2_read_{name}.gz"));
    let packed = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    fstool::compression::decompress(fstool::compression::Algo::Gzip, &packed, 64 << 20).unwrap()
}

/// The deterministic source data; `pat` in the fixture script.
fn pattern(seed: u32, size: usize, rand_every: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size + 4096);
    let mut b = 0usize;
    while out.len() < size {
        if b % 4 == 3 {
            out.extend_from_slice(&[0u8; 4096]);
        } else if b.is_multiple_of(rand_every) {
            let mut x = seed
                .wrapping_mul(0x9E37_79B1)
                .wrapping_add((b as u32).wrapping_mul(2_654_435_761))
                .wrapping_add(12345);
            for _ in 0..4096 {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                out.push((x >> 16) as u8);
            }
        } else {
            let line = format!("seed {seed} block {b:08}\n");
            out.extend(line.bytes().cycle().take(4096));
        }
        b += 1;
    }
    out.truncate(size);
    out
}

fn overlay(disk: &mut [u8], src: &[u8], off: usize, len: usize) {
    disk[off..off + len].copy_from_slice(&src[off..off + len]);
}

fn zero(disk: &mut [u8], off: usize, len: usize) {
    disk[off..off + len].fill(0);
}

fn mem(bytes: Vec<u8>) -> Box<dyn BlockDevice> {
    Box::new(MemoryBackend::from_bytes(bytes))
}

fn open_mem(name: &str) -> Qcow2Reader {
    Qcow2Reader::from_device(mem(fixture(name))).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Read the whole disk in chunks that straddle cluster and subcluster
/// boundaries, then again through `Read + Seek`.
fn read_all(dev: &mut dyn BlockDevice) -> Vec<u8> {
    let size = dev.total_size() as usize;
    let mut out = vec![0u8; size];
    let mut at = 0;
    while at < size {
        let n = 7919.min(size - at);
        dev.read_at(at as u64, &mut out[at..at + n]).unwrap();
        at += n;
    }
    let mut stream = Vec::new();
    dev.seek(SeekFrom::Start(0)).unwrap();
    dev.read_to_end(&mut stream).unwrap();
    assert!(stream == out, "Read + Seek disagrees with read_at");
    out
}

fn first_diff(a: &[u8], b: &[u8]) -> Option<usize> {
    if a.len() != b.len() {
        return Some(a.len().min(b.len()));
    }
    a.iter().zip(b).position(|(x, y)| x != y)
}

/// Compare a device with the expected disk, and with qemu's rendering of
/// `file` when the reference directory is available.
fn check(file: &str, dev: &mut dyn BlockDevice, expected: &[u8]) {
    assert_eq!(dev.total_size(), expected.len() as u64, "{file}: size");
    let got = read_all(dev);
    assert_eq!(
        first_diff(&got, expected),
        None,
        "{file}: first differing byte"
    );
    if let Some(dir) = std::env::var_os("QCOW2_REF_DIR") {
        let reference = std::fs::read(Path::new(&dir).join(format!("{file}.raw"))).unwrap();
        // `qemu-img convert -l` renders a snapshot at the image's current
        // size; past the snapshot's own size there are only zeros.
        let (head, tail) = reference.split_at(got.len().min(reference.len()));
        assert_eq!(first_diff(&got, head), None, "{file}: differs from qemu");
        assert!(
            tail.iter().all(|&v| v == 0),
            "{file}: qemu has data past the end"
        );
    }
}

/// Lay fixtures out in a temporary directory under the names the image
/// headers use for each other.
fn stage(names: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in names {
        std::fs::write(dir.path().join(name), fixture(name)).unwrap();
    }
    dir
}

/// The read-write backend must refuse what it cannot write. Call with no
/// other handle on the file open, or the lock is what refuses.
fn assert_writer_refuses(path: impl AsRef<Path>) {
    let err = Qcow2Backend::open(path).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
}

fn a96() -> Vec<u8> {
    pattern(1, 96 * K, 8)
}
fn a2m() -> Vec<u8> {
    pattern(1, 2112 * K, 64)
}
fn a320() -> Vec<u8> {
    pattern(1, 320 * K, 16)
}
fn a6m() -> Vec<u8> {
    pattern(1, 6144 * K, 128)
}
fn a32() -> Vec<u8> {
    pattern(1, 32 * K, 2)
}
fn b_pat() -> Vec<u8> {
    pattern(2, 1024 * K, 8)
}
fn c_pat() -> Vec<u8> {
    pattern(3, 1024 * K, 8)
}

fn chain_mid() -> Vec<u8> {
    let mut disk = pattern(1, 192 * K, 8);
    disk.resize(256 * K, 0);
    let b = b_pat();
    overlay(&mut disk, &b, 8 * K, 12 * K);
    overlay(&mut disk, &b, 100 * K, 5000);
    zero(&mut disk, 40 * K, 8 * K);
    overlay(&mut disk, &b, 200 * K, 4 * K);
    disk
}

fn chain_top() -> Vec<u8> {
    let mut disk = chain_mid();
    disk.resize(320 * K, 0);
    let c = c_pat();
    overlay(&mut disk, &c, 2 * K, 2 * K);
    overlay(&mut disk, &c, 70 * K, 10 * K);
    zero(&mut disk, 16 * K, 6 * K);
    zero(&mut disk, 300 * K, 20 * K);
    disk
}

#[test]
fn probe_recognises_versions_1_to_3_only() {
    for name in ["c512.qcow2", "c4k_v2.qcow2", "v1.qcow"] {
        assert!(qcow2::probe(mem(fixture(name)).as_mut()).unwrap(), "{name}");
    }
    assert!(!qcow2::probe(mem(fixture("chain_base.raw")).as_mut()).unwrap());
    assert!(!qcow2::probe(mem(b"QFI\xfb".to_vec()).as_mut()).unwrap());
    let mut future = fixture("c512.qcow2");
    future[7] = 4;
    assert!(!qcow2::probe(mem(future).as_mut()).unwrap());
}

#[test]
fn cluster_sizes_from_512_bytes_to_2_mib() {
    let mut r = open_mem("c512.qcow2");
    assert_eq!((r.header().version, r.header().cluster_bits), (3, 9));
    // 96 KiB at 512-byte clusters spans three L2 tables.
    assert_eq!(r.header().l1_size, 3);
    check("c512.qcow2", &mut r, &a96());

    let mut r = open_mem("c4k_v2.qcow2");
    assert_eq!((r.header().version, r.header().cluster_bits), (2, 12));
    check("c4k_v2.qcow2", &mut r, &a2m());

    let mut r = open_mem("c2m.qcow2");
    assert_eq!(r.header().cluster_bits, 21);
    check("c2m.qcow2", &mut r, &a6m());
}

#[test]
fn sparse_disk_spanning_two_l2_tables() {
    let mut r = open_mem("c64k.qcow2");
    assert_eq!(r.total_size(), 1 << 30);
    let a = a320();
    let mut buf = vec![0u8; 200 * K];
    r.read_at(0, &mut buf).unwrap();
    assert_eq!(first_diff(&buf[..130 * K], &a[..130 * K]), None);
    assert!(buf[130 * K..].iter().all(|&v| v == 0));

    // 72 KiB of 0x5a straddling the 512 MiB boundary, where the second
    // L1 entry starts.
    let start = (512u64 << 20) - 64 * K as u64;
    r.read_at(start, &mut buf).unwrap();
    for (i, &v) in buf.iter().enumerate() {
        let want = if (60 * K..132 * K).contains(&i) {
            0x5a
        } else {
            0
        };
        assert_eq!(v, want, "offset {start}+{i}");
    }
    r.read_at((1 << 30) - 200 * K as u64, &mut buf).unwrap();
    assert!(buf.iter().all(|&v| v == 0));
    assert!(matches!(
        r.read_at((1 << 30) - 10, &mut buf[..11]),
        Err(Error::OutOfBounds { .. })
    ));
}

#[test]
fn zlib_compressed_clusters() {
    // `convert -c` packs the streams back to back, so their descriptors
    // straddle host cluster boundaries throughout.
    check("zlib_c512.qcow2", &mut open_mem("zlib_c512.qcow2"), &a96());
    check("zlib_c4k.qcow2", &mut open_mem("zlib_c4k.qcow2"), &a2m());
    check("zlib_c64k.qcow2", &mut open_mem("zlib_c64k.qcow2"), &a320());
    check("zlib_c2m.qcow2", &mut open_mem("zlib_c2m.qcow2"), &a6m());
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_compressed_clusters() {
    let mut r = open_mem("zstd_c4k.qcow2");
    assert_eq!(r.header().compression_type, 1);
    check("zstd_c4k.qcow2", &mut r, &a2m());
    check("zstd_c64k.qcow2", &mut open_mem("zstd_c64k.qcow2"), &a320());
    check("zstd_c2m.qcow2", &mut open_mem("zstd_c2m.qcow2"), &a6m());
}

#[cfg(not(feature = "zstd"))]
#[test]
fn zstd_clusters_name_the_missing_feature() {
    let mut r = open_mem("zstd_c4k.qcow2");
    let mut buf = [0u8; 512];
    let err = r.read_at(4096, &mut buf).unwrap_err();
    assert!(
        matches!(&err, Error::Unsupported(m) if m.contains("zstd")),
        "{err}"
    );
}

#[test]
fn extended_l2_subclusters() {
    let mut r = open_mem("extl2.qcow2");
    assert!(r.header().extended_l2());
    // 2 KiB subclusters under 4 KiB source blocks: allocated and
    // unallocated subclusters alternate inside every cluster.
    check("extl2.qcow2", &mut r, &a320());
}

#[cfg(feature = "zstd")]
#[test]
fn extended_l2_with_zstd_clusters() {
    let mut r = open_mem("extl2_zstd.qcow2");
    assert!(r.header().extended_l2());
    check("extl2_zstd.qcow2", &mut r, &a320());
}

#[test]
fn backing_chain_through_formats_and_sizes() {
    let dir = stage(&["chain_base.raw", "chain_mid.qcow2", "chain_top.qcow2"]);
    assert_writer_refuses(dir.path().join("chain_top.qcow2"));
    let mut mid = Qcow2Reader::open(dir.path().join("chain_mid.qcow2")).unwrap();
    assert_eq!(mid.backing_file(), Some("chain_base.raw"));
    assert_eq!(mid.backing_format(), Some("raw"));
    check("chain_mid.qcow2", &mut mid, &chain_mid());

    // Extended-L2 overlay: data, zero and fall-through subclusters in one
    // cluster, over a parent that is itself an overlay of a smaller raw.
    let mut top = Qcow2Reader::open(dir.path().join("chain_top.qcow2")).unwrap();
    assert_eq!(top.backing_format(), Some("qcow2"));
    check("chain_top.qcow2", &mut top, &chain_top());

    // The same chain under the restrictive policy: all names are
    // relative and stay in the directory.
    let opts = Qcow2Options::new().external(ExternalPolicy::ImageDirectory);
    let mut top = Qcow2Reader::open_with(dir.path().join("chain_top.qcow2"), opts).unwrap();
    check("chain_top.qcow2", &mut top, &chain_top());

    // The path-based backend hands the extended-L2 image to the reader.
    let mut top = Qcow2Backend::open_read_only(dir.path().join("chain_top.qcow2")).unwrap();
    check("chain_top.qcow2", &mut top, &chain_top());
}

/// A parent in another container format goes through fstool's generic
/// opener.
#[cfg(feature = "vmdk")]
#[test]
fn backing_file_in_another_container_format() {
    let dir = stage(&["chain_base.vmdk", "overvmdk.qcow2"]);
    let mut expected = pattern(1, 192 * K, 8);
    overlay(&mut expected, &c_pat(), 20 * K, 6 * K);
    let mut r = Qcow2Reader::open(dir.path().join("overvmdk.qcow2")).unwrap();
    assert_eq!(r.backing_format(), Some("vmdk"));
    check("overvmdk.qcow2", &mut r, &expected);
    drop(r);
    // The read-write backend accepts the same parent.
    let mut b = Qcow2Backend::open(dir.path().join("overvmdk.qcow2")).unwrap();
    check("overvmdk.qcow2", &mut b, &expected);
}

#[test]
fn chain_from_caller_supplied_devices_and_resolver() {
    // Devices: nothing is opened by name.
    let base = mem(fixture("chain_base.raw"));
    let mid = Qcow2Reader::from_device_with(
        mem(fixture("chain_mid.qcow2")),
        Qcow2Options::new()
            .external(ExternalPolicy::Refuse)
            .backing_device(base),
    )
    .unwrap();
    let mut top = Qcow2Reader::from_device_with(
        mem(fixture("chain_top.qcow2")),
        Qcow2Options::new()
            .external(ExternalPolicy::Refuse)
            .backing_device(Box::new(mid)),
    )
    .unwrap();
    check("chain_top.qcow2", &mut top, &chain_top());

    // Resolver: asked once per link, with the header's own words.
    let mut asked = Vec::new();
    let opts = Qcow2Options::new().resolver(|r| {
        asked.push((
            r.role,
            r.name.to_owned(),
            r.format.map(str::to_owned),
            r.depth,
        ));
        assert!(r.image_dir.is_none());
        let base = mem(fixture("chain_base.raw"));
        let mid = Qcow2Reader::from_device_with(
            mem(fixture(r.name)),
            Qcow2Options::new().backing_device(base),
        )?;
        Ok(Box::new(mid) as Box<dyn BlockDevice>)
    });
    let mut top = Qcow2Reader::from_device_with(mem(fixture("chain_top.qcow2")), opts).unwrap();
    check("chain_top.qcow2", &mut top, &chain_top());
    drop(top);
    assert_eq!(
        asked,
        [(
            ExternalRole::Backing,
            "chain_mid.qcow2".to_owned(),
            Some("qcow2".to_owned()),
            0
        )]
    );
}

fn refusal(result: fstool::Result<Qcow2Reader>) -> String {
    match result {
        Err(Error::Unsupported(msg)) => msg,
        Err(other) => panic!("expected a refusal, got {other}"),
        Ok(_) => panic!("expected a refusal, the image opened"),
    }
}

#[test]
fn external_references_are_refused_on_request() {
    let dir = stage(&["chain_base.raw", "chain_mid.qcow2", "ext.qcow2", "ext.data"]);
    for image in ["chain_mid.qcow2", "ext.qcow2"] {
        let opts = Qcow2Options::new().external(ExternalPolicy::Refuse);
        let msg = refusal(Qcow2Reader::open_with(dir.path().join(image), opts));
        assert!(msg.contains("refused"), "{msg}");
    }
    // A device has no directory: a relative name cannot be resolved.
    let msg = refusal(Qcow2Reader::from_device(mem(fixture("chain_mid.qcow2"))));
    assert!(msg.contains("chain_base.raw"), "{msg}");
    // …unless the caller says where the image came from.
    let opts = Qcow2Options::new().image_dir(dir.path());
    let mut mid = Qcow2Reader::from_device_with(mem(fixture("chain_mid.qcow2")), opts).unwrap();
    check("chain_mid.qcow2", &mut mid, &chain_mid());
}

/// An overlay whose header names `backing` verbatim, made by fstool's
/// writer, with one cluster of its own.
fn overlay_naming(path: &Path, backing: &Path) {
    let mut ov =
        Qcow2Backend::create_with_backing(path, 0, 65536, Some((backing, Some("raw")))).unwrap();
    ov.write_at(4096, b"overlay").unwrap();
    ov.sync().unwrap();
}

#[test]
fn absolute_backing_path_is_refused_within_image_directory() {
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.raw");
    std::fs::write(&secret, vec![0x42u8; 128 * K]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("abs.qcow2");
    overlay_naming(&image, &secret);

    // Today's default follows the absolute path, as qemu does.
    let mut open = Qcow2Reader::open(&image).unwrap();
    assert_eq!(open.backing_file(), secret.to_str());
    let mut buf = [0u8; 16];
    open.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0x42; 16]);
    open.read_at(4096, &mut buf).unwrap();
    assert_eq!(&buf[..7], b"overlay");

    for policy in [ExternalPolicy::ImageDirectory, ExternalPolicy::Refuse] {
        let opts = Qcow2Options::new().external(policy);
        let msg = refusal(Qcow2Reader::open_with(&image, opts));
        assert!(
            msg.contains("secret.raw") && msg.contains("refused"),
            "{msg}"
        );
    }

    // The same file inside the image's directory is fine.
    std::fs::write(dir.path().join("inside.raw"), vec![0x24u8; 128 * K]).unwrap();
    let image = dir.path().join("rel.qcow2");
    overlay_naming(&image, Path::new("inside.raw"));
    let opts = Qcow2Options::new().external(ExternalPolicy::ImageDirectory);
    let mut open = Qcow2Reader::open_with(&image, opts).unwrap();
    open.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0x24; 16]);
}

#[test]
fn image_directory_policy_blocks_dotdot_and_symlink_escapes() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("images");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(root.path().join("secret.raw"), vec![0x42u8; 128 * K]).unwrap();
    let restricted = || Qcow2Options::new().external(ExternalPolicy::ImageDirectory);

    let image = dir.join("dotdot.qcow2");
    overlay_naming(&image, Path::new("../secret.raw"));
    assert!(Qcow2Reader::open(&image).is_ok());
    let msg = refusal(Qcow2Reader::open_with(&image, restricted()));
    assert!(msg.contains("../secret.raw"), "{msg}");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.path().join("secret.raw"), dir.join("link.raw")).unwrap();
        let image = dir.join("link.qcow2");
        overlay_naming(&image, Path::new("link.raw"));
        assert!(Qcow2Reader::open(&image).is_ok());
        let msg = refusal(Qcow2Reader::open_with(&image, restricted()));
        assert!(msg.contains("outside"), "{msg}");
    }

    // qemu's pseudo-filenames are never treated as paths.
    let image = dir.join("proto.qcow2");
    std::fs::write(dir.join("inside.raw"), vec![0u8; 128 * K]).unwrap();
    overlay_naming(&image, Path::new("inside.raw"));
    let mut bytes = std::fs::read(&image).unwrap();
    let at = bytes.windows(10).position(|w| w == b"inside.raw").unwrap();
    bytes[at..at + 10].copy_from_slice(b"nbd://h/ab");
    std::fs::write(&image, bytes).unwrap();
    let msg = refusal(Qcow2Reader::open(&image));
    assert!(msg.contains("nbd://"), "{msg}");
}

fn ext_expected() -> Vec<u8> {
    let mut disk = pattern(1, 128 * K, 8);
    zero(&mut disk, 16 * K, 8 * K);
    disk
}

#[test]
fn external_data_file() {
    let dir = stage(&["ext.qcow2", "ext.data", "extraw.qcow2", "extraw.data"]);
    assert_writer_refuses(dir.path().join("ext.qcow2"));
    assert_writer_refuses(dir.path().join("extraw.qcow2"));
    let mut r = Qcow2Reader::open(dir.path().join("ext.qcow2")).unwrap();
    assert!(r.header().has_external_data_file() && !r.header().data_file_raw());
    assert_eq!(r.data_file_name(), Some("ext.data"));
    check("ext.qcow2", &mut r, &ext_expected());
    // Not raw: the zeroed range lives only in the L2 tables, and the data
    // file still holds the old bytes there — as does guest offset 0,
    // which is host offset 0 and told apart only by the COPIED flag.
    let data = fixture("ext.data");
    assert_eq!(data[16 * K..24 * K], pattern(1, 128 * K, 8)[16 * K..24 * K]);

    let mut r = Qcow2Reader::open(dir.path().join("extraw.qcow2")).unwrap();
    assert!(r.header().data_file_raw());
    check("extraw.qcow2", &mut r, &ext_expected());
    assert_eq!(fixture("extraw.data"), ext_expected());

    // Device-supplied, with every path refused.
    let opts = Qcow2Options::new()
        .external(ExternalPolicy::Refuse)
        .data_file_device(mem(data));
    let mut r = Qcow2Reader::from_device_with(mem(fixture("ext.qcow2")), opts).unwrap();
    check("ext.qcow2", &mut r, &ext_expected());

    // Through the path-based backend, read-only only.
    let mut r = Qcow2Backend::open_read_only(dir.path().join("ext.qcow2")).unwrap();
    check("ext.qcow2", &mut r, &ext_expected());
}

#[test]
fn qcow_version_1() {
    let mut r = open_mem("v1.qcow");
    assert_eq!(r.header().version, 1);
    assert_eq!((r.header().cluster_bits, r.header().v1_l2_bits), (12, 9));
    check("v1.qcow", &mut r, &a96());
    // Compressed clusters with byte-granular lengths.
    check("v1c.qcow", &mut open_mem("v1c.qcow"), &a96());

    // A version 1 overlay (no backing format field) over a raw file,
    // larger than it; and a qcow2 overlay over a version 1 image.
    let dir = stage(&["chain_base.raw", "v1bk.qcow", "v1.qcow", "overqcow.qcow2"]);
    assert_writer_refuses(dir.path().join("v1bk.qcow"));
    let mut expected = pattern(1, 192 * K, 8);
    expected.resize(224 * K, 0);
    let b = b_pat();
    overlay(&mut expected, &b, 4 * K, 9 * K);
    overlay(&mut expected, &b, 196 * K, 20 * K);
    let mut r = Qcow2Reader::open(dir.path().join("v1bk.qcow")).unwrap();
    assert_eq!(
        (r.backing_file(), r.backing_format()),
        (Some("chain_base.raw"), None)
    );
    check("v1bk.qcow", &mut r, &expected);
    let mut r = Qcow2Backend::open_read_only(dir.path().join("v1bk.qcow")).unwrap();
    check("v1bk.qcow", &mut r, &expected);

    let mut expected = a96();
    overlay(&mut expected, &c_pat(), 20 * K, 6 * K);
    let mut r = Qcow2Reader::open(dir.path().join("overqcow.qcow2")).unwrap();
    assert_eq!(r.backing_format(), Some("qcow"));
    check("overqcow.qcow2", &mut r, &expected);
    // The read-write backend follows a `qcow` parent as well.
    let mut r = Qcow2Backend::open_read_only(dir.path().join("overqcow.qcow2")).unwrap();
    check("overqcow.qcow2", &mut r, &expected);
}

#[test]
fn internal_snapshots_with_different_l1_sizes() {
    let s1 = a96()[..64 * K].to_vec();
    let mut s2 = s1.clone();
    s2.resize(160 * K, 0);
    overlay(&mut s2, &b_pat(), 60 * K, 40 * K);
    let mut active = s2.clone();
    overlay(&mut active, &c_pat(), 0, 8 * K);
    zero(&mut active, 100 * K, 30 * K);

    let mut r = open_mem("snap.qcow2");
    let snaps = r.snapshots().unwrap();
    assert_eq!(
        snaps
            .iter()
            .map(|s| (s.name.as_str(), s.virtual_size))
            .collect::<Vec<_>>(),
        [("s1", 64 * K as u64), ("s2", 160 * K as u64)]
    );
    // 512-byte clusters: one L2 table maps 32 KiB.
    assert_eq!((snaps[0].l1_size, snaps[1].l1_size), (2, 5));
    assert_eq!(r.header().l1_size, 5);
    check("snap.qcow2", &mut r, &active);

    let open = |sel: &str| {
        Qcow2Reader::from_device_with(
            mem(fixture("snap.qcow2")),
            Qcow2Options::new().snapshot(sel),
        )
    };
    check("snap.qcow2.s1", &mut open("s1").unwrap(), &s1);
    check("snap.qcow2.s2", &mut open("2").unwrap(), &s2);
    assert!(matches!(open("nope"), Err(Error::InvalidArgument(_))));

    // Clusters shared with a snapshot carry a refcount above one.
    let clusters = fixture("snap.qcow2").len() as u64 / 512;
    let counts: Vec<u64> = (0..clusters)
        .map(|i| r.cluster_refcount(i).unwrap())
        .collect();
    assert_eq!(counts[0], 1);
    assert!(counts.contains(&3) && counts.contains(&2));
    assert_eq!(r.cluster_refcount(1 << 40).unwrap(), 0);

    // The path-based backend agrees.
    let dir = stage(&["snap.qcow2"]);
    let mut b = Qcow2Backend::open_internal_snapshot(dir.path().join("snap.qcow2"), "s1").unwrap();
    check("snap.qcow2.s1", &mut b, &s1);
}

#[test]
fn snapshot_vm_state() {
    let mut active = open_mem("vmstate.qcow2");
    let snaps = active.snapshots().unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].name, "vm1");
    let len = snaps[0].vm_state_size;
    // `qemu-img snapshot -l` reports 1.08 KiB for this `savevm`.
    assert!((1024..1200).contains(&len), "{len}");
    assert_eq!(active.vm_state_size(), 0);
    check("vmstate.qcow2", &mut active, &a32());

    let opts = Qcow2Options::new().snapshot("vm1");
    let mut snap = Qcow2Reader::from_device_with(mem(fixture("vmstate.qcow2")), opts).unwrap();
    assert_eq!(snap.vm_state_size(), len);
    let mut state = vec![0u8; len as usize];
    snap.read_vm_state(0, &mut state).unwrap();
    // A migration stream: "QEVM", version 3.
    assert_eq!(state[..8], [b'Q', b'E', b'V', b'M', 0, 0, 0, 3]);
    assert!(state[8..].iter().any(|&v| v != 0));
    let mut tail = [0u8; 16];
    snap.read_vm_state(len - 16, &mut tail).unwrap();
    assert_eq!(tail, state[state.len() - 16..]);
    assert!(snap.read_vm_state(len - 15, &mut tail).is_err());
    // The saved disk is still the disk.
    check("vmstate.qcow2", &mut snap, &a32());
}

#[test]
fn every_refcount_width() {
    let expected = a96()[..24 * K].to_vec();
    for bits in [1u32, 2, 4, 8, 32, 64] {
        let name = format!("rc{bits}.qcow2");
        let bytes = fixture(&name);
        let clusters = bytes.len() as u64 / 512;
        let mut r = Qcow2Reader::from_device(mem(bytes)).unwrap();
        assert_eq!(r.header().refcount_bits(), bits, "{name}");
        check(&name, &mut r, &expected);
        // Every cluster of a freshly converted image is referenced once.
        for i in 0..clusters {
            assert_eq!(r.cluster_refcount(i).unwrap(), 1, "{name} cluster {i}");
        }
        assert_eq!(r.cluster_refcount(clusters + 7).unwrap(), 0, "{name}");

        // The writer only does 16-bit refcounts and says so.
        let dir = stage(&[&name]);
        assert_writer_refuses(dir.path().join(&name));
        let mut b = Qcow2Backend::open_read_only(dir.path().join(&name)).unwrap();
        check(&name, &mut b, &expected);
    }
}

#[test]
fn dirty_image_reads_consistently() {
    let mut r = open_mem("dirty.qcow2");
    assert!(r.header().is_dirty());
    let mut expected = vec![0u8; 64 * K];
    overlay(&mut expected, &a96(), 4 * K, 40 * K);
    check("dirty.qcow2", &mut r, &expected);
}

#[test]
fn corrupt_bit_is_refused_clearly() {
    let mut bytes = fixture("c512.qcow2");
    bytes[79] |= 2; // incompatible_features bit 1
    let err = Qcow2Reader::from_device(mem(bytes.clone())).unwrap_err();
    assert!(
        matches!(&err, Error::InvalidImage(m) if m.contains("marked corrupt")),
        "{err}"
    );
    let opts = Qcow2Options::new().allow_corrupt(true);
    let mut r = Qcow2Reader::from_device_with(mem(bytes.clone()), opts).unwrap();
    assert!(r.header().is_corrupt());
    assert_eq!(first_diff(&read_all(&mut r), &a96()), None);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("corrupt.qcow2");
    std::fs::write(&path, bytes).unwrap();
    assert_writer_refuses(&path);
    let err = Qcow2Backend::open_read_only(&path).unwrap_err();
    assert!(
        matches!(&err, Error::InvalidImage(m) if m.contains("marked corrupt")),
        "{err}"
    );

    // An incompatible bit nobody has defined yet is refused too.
    let mut bytes = fixture("c512.qcow2");
    bytes[79] |= 0x20;
    let err = Qcow2Reader::from_device(mem(bytes)).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
}

#[test]
fn feature_name_table_and_bitmaps() {
    // qemu writes the (optional) name table where the header has room.
    let names = open_mem("extl2.qcow2").header().feature_names();
    assert_eq!(names.len(), 8);
    assert!(
        names
            .iter()
            .any(|f| (f.kind, f.bit, f.name.as_str()) == (0, 0, "dirty bit"))
    );
    assert!(
        names
            .iter()
            .any(|f| (f.kind, f.bit, f.name.as_str()) == (0, 4, "extended L2 entries"))
    );
    assert!(
        names
            .iter()
            .any(|f| (f.kind, f.bit, f.name.as_str()) == (2, 1, "raw external data"))
    );

    // Writing would leave the bitmaps stale, so only reading is allowed.
    let dir = stage(&["bitmap.qcow2"]);
    assert_writer_refuses(dir.path().join("bitmap.qcow2"));
    let mut r = open_mem("bitmap.qcow2");
    let ext = r.header().bitmaps_extension().unwrap();
    assert_eq!(ext.nb_bitmaps, 2);
    let bitmaps = r.bitmaps().unwrap();
    assert_eq!(
        bitmaps
            .iter()
            .map(|b| (b.name.as_str(), b.granularity_bits, b.flags))
            .collect::<Vec<_>>(),
        [("dirty0", 12, 2), ("second-bitmap", 12, 0)]
    );
    // Bitmaps do not change what the disk reads as.
    let mut expected = vec![0u8; 64 * K];
    overlay(&mut expected, &a96(), 8 * K, 20 * K);
    check("bitmap.qcow2", &mut r, &expected);
    assert!(open_mem("c4k_v2.qcow2").bitmaps().unwrap().is_empty());
}

#[test]
fn preallocated_metadata() {
    let mut expected = vec![0u8; 64 * K];
    overlay(&mut expected, &a96(), 8 * K, 8 * K);
    check("prealloc.qcow2", &mut open_mem("prealloc.qcow2"), &expected);
}

#[cfg(feature = "qcow2-crypto")]
mod encrypted {
    use super::*;

    const PASSWORD: &str = "fstool-secret";

    fn open(name: &str, password: &str) -> fstool::Result<Qcow2Reader> {
        Qcow2Reader::from_device_with(mem(fixture(name)), Qcow2Options::new().password(password))
    }

    /// Every LUKS parameter combination qemu-img could be made to create.
    #[test]
    fn luks_ciphers_modes_ivs_and_hashes() {
        let variants = [
            "luks_aes256_xts_plain64_sha256",
            "luks_aes128_xts_plain_sha1",
            "luks_aes192_xts_plain64_sha256",
            "luks_aes128_cbc_essiv_sha256",
            "luks_aes256_cbc_essiv_sha256_sha384",
            "luks_aes128_cbc_plain_md5",
            "luks_aes128_cbc_plain64_sha512",
            "luks_aes128_ecb_sha224",
            "luks_aes128_ctr_plain64_ripemd160",
            "luks_serpent128_cbc_plain64_sha256",
            "luks_serpent128_xts_plain64_sha256",
            "luks_twofish128_cbc_essiv_sha256",
            "luks_twofish256_ecb_sha256",
            "luks_cast5_cbc_plain64_sha256",
        ];
        for name in variants {
            let file = format!("{name}.qcow2");
            let mut r = open(&file, PASSWORD).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(r.is_encrypted());
            assert_eq!(r.header().crypt_method, 2);
            check(&file, &mut r, &a32());
        }
    }

    #[test]
    fn wrong_or_missing_password() {
        let file = "luks_aes128_cbc_essiv_sha256.qcow2";
        assert!(matches!(
            open(file, "not it"),
            Err(Error::InvalidArgument(_))
        ));
        let err = Qcow2Reader::from_device(mem(fixture(file))).unwrap_err();
        assert!(
            matches!(&err, Error::InvalidArgument(m) if m.contains("password")),
            "{err}"
        );
    }

    #[test]
    fn legacy_aes() {
        let mut r = open("aes.qcow2", PASSWORD).unwrap();
        assert_eq!(r.header().crypt_method, 1);
        check("aes.qcow2", &mut r, &a32());
        // No key check exists in this scheme: a wrong key yields noise.
        let mut r = open("aes.qcow2", "not it").unwrap();
        assert!(first_diff(&read_all(&mut r), &a32()).is_some());

        let mut r = open("v1aes.qcow", PASSWORD).unwrap();
        assert_eq!((r.header().version, r.header().crypt_method), (1, 1));
        check("v1aes.qcow", &mut r, &a32());
    }

    /// `compression_type = zstd` in an encrypted image, with a compressed
    /// cluster (written by `qemu-io write -c`) next to encrypted ones.
    #[cfg(feature = "zstd")]
    #[test]
    fn encrypted_image_with_compressed_cluster() {
        let mut r = open("luks_zstd.qcow2", PASSWORD).unwrap();
        assert_eq!(r.header().compression_type, 1);
        check("luks_zstd.qcow2", &mut r, &a32());

        let dir = stage(&["luks_zstd.qcow2"]);
        let path = dir.path().join("luks_zstd.qcow2");
        let mut b = Qcow2Backend::open_encrypted_read_only(&path, PASSWORD).unwrap();
        check("luks_zstd.qcow2", &mut b, &a32());
    }

    #[test]
    fn encrypted_images_survive_damage() {
        let opts = || Qcow2Options::new().password(PASSWORD);
        for name in ["aes.qcow2", "v1aes.qcow"] {
            mangle(name, 150, &opts);
        }
        // LUKS: every open runs the KDF, so fewer rounds.
        mangle("luks_aes128_cbc_essiv_sha256.qcow2", 24, &opts);
    }
}

// ---- robustness -------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Open a damaged image and read around in it. Any `Ok` or `Err` will do;
/// a panic, a hang or a huge allocation will not.
fn poke<'a>(bytes: Vec<u8>, opts: &impl Fn() -> Qcow2Options<'a>) {
    // References resolve to a small blank device, so damage to a name
    // cannot reach the file system.
    let opts = opts()
        .allow_corrupt(true)
        .resolver(|_| Ok(mem(vec![0u8; 64 * K])));
    let Ok(mut r) = Qcow2Reader::from_device_with(mem(bytes), opts) else {
        return;
    };
    let size = r.total_size();
    let mut buf = vec![0u8; 24 * K];
    for at in [0, size / 3, size.saturating_sub(buf.len() as u64)] {
        let n = (size - at).min(buf.len() as u64) as usize;
        let _ = r.read_at(at, &mut buf[..n]);
    }
    let _ = r.snapshots();
    let _ = r.bitmaps();
    for i in [0, 1, 5, u64::MAX / 3] {
        let _ = r.cluster_refcount(i);
    }
    let _ = r.read_vm_state(0, &mut buf[..64]);
}

fn mangle<'a>(name: &str, flips: usize, opts: &impl Fn() -> Qcow2Options<'a>) {
    let image = fixture(name);
    // Truncations: around every header field boundary, then coarsely.
    let mut cuts = vec![0, 1, 4, 8, 47, 48, 71, 72, 103, 104, 112, 511, 512, 513];
    cuts.extend((1..48).map(|i| image.len() * i / 48));
    for cut in cuts {
        poke(image[..cut.min(image.len())].to_vec(), opts);
    }
    // Byte flips: half in the header cluster, half anywhere (L1, L2,
    // refcounts, snapshot table, compressed streams, LUKS header).
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ name.len() as u64);
    for i in 0..flips {
        let mut bytes = image.clone();
        for _ in 0..1 + i % 3 {
            let span = if rng.next() & 1 == 0 {
                512.min(bytes.len())
            } else {
                bytes.len()
            };
            let at = (rng.next() % span as u64) as usize;
            bytes[at] = match rng.next() % 4 {
                0 => 0,
                1 => 0xff,
                _ => rng.next() as u8,
            };
        }
        poke(bytes, opts);
    }
    // Snapshot selection on a damaged snapshot table.
    for sel in ["s1", "vm1"] {
        let mut bytes = image.clone();
        let at = (rng.next() % bytes.len() as u64) as usize;
        bytes[at] ^= 0x55;
        let _ = Qcow2Reader::from_device_with(
            mem(bytes),
            opts().external(ExternalPolicy::Refuse).snapshot(sel),
        );
    }
}

#[test]
fn damaged_images_never_panic() {
    let plain = Qcow2Options::new;
    for name in [
        "c512.qcow2",
        "zlib_c512.qcow2",
        "zlib_c64k.qcow2",
        "extl2.qcow2",
        "chain_mid.qcow2",
        "chain_top.qcow2",
        "ext.qcow2",
        "extraw.qcow2",
        "v1.qcow",
        "v1c.qcow",
        "v1bk.qcow",
        "snap.qcow2",
        "vmstate.qcow2",
        "rc1.qcow2",
        "rc64.qcow2",
        "bitmap.qcow2",
        "dirty.qcow2",
        "prealloc.qcow2",
    ] {
        mangle(name, 250, &plain);
    }
    #[cfg(feature = "zstd")]
    for name in ["zstd_c64k.qcow2", "extl2_zstd.qcow2"] {
        mangle(name, 250, &plain);
    }
}

/// Header fields pushed to their extremes, one at a time.
#[test]
fn hostile_header_fields() {
    let image = fixture("c512.qcow2");
    let put = |at: usize, value: &[u8]| {
        let mut bytes = image.clone();
        bytes[at..at + value.len()].copy_from_slice(value);
        bytes
    };
    let cases: Vec<Vec<u8>> = vec![
        put(24, &u64::MAX.to_be_bytes()), // virtual size
        put(24, &(1u64 << 62).to_be_bytes()),
        put(36, &u32::MAX.to_be_bytes()),       // l1_size
        put(36, &0x0040_0000u32.to_be_bytes()), // the largest legal L1
        put(40, &u64::MAX.to_be_bytes()),       // l1_table_offset
        put(48, &u64::MAX.to_be_bytes()),       // refcount_table_offset
        put(56, &u32::MAX.to_be_bytes()),       // refcount_table_clusters
        put(60, &u32::MAX.to_be_bytes()),       // nb_snapshots
        put(64, &u64::MAX.to_be_bytes()),       // snapshots_offset
        put(20, &21u32.to_be_bytes()),          // cluster_bits
        put(20, &64u32.to_be_bytes()),
        put(96, &6u32.to_be_bytes()), // refcount_order
        put(96, &7u32.to_be_bytes()),
        put(100, &u32::MAX.to_be_bytes()), // header_length
        put(8, &u64::MAX.to_be_bytes()),   // backing_file_offset
        put(16, &u32::MAX.to_be_bytes()),  // backing_file_size
        put(72, &u64::MAX.to_be_bytes()),  // incompatible_features
        put(72, &0x14u64.to_be_bytes()),   // data file + extended L2
        put(32, &2u32.to_be_bytes()),      // crypt_method without a header
    ];
    for bytes in cases {
        poke(bytes, &Qcow2Options::new);
    }

    // A backing chain that names itself stops at the depth limit.
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("loop.qcow2");
    std::fs::write(dir.path().join("seed.raw"), vec![0u8; 64 * K]).unwrap();
    let mut ov =
        Qcow2Backend::create_with_backing(&image, 0, 65536, Some((Path::new("seed.raw"), None)))
            .unwrap();
    ov.sync().unwrap();
    drop(ov);
    let mut bytes = std::fs::read(&image).unwrap();
    let at = bytes.windows(8).position(|w| w == b"seed.raw").unwrap();
    bytes[at..at + 8].copy_from_slice(b"loop.qco");
    std::fs::write(dir.path().join("loop.qco"), &bytes).unwrap();
    let err = Qcow2Reader::open(PathBuf::from(dir.path()).join("loop.qco")).unwrap_err();
    assert!(
        matches!(&err, Error::InvalidImage(m) if m.contains("deeper")),
        "{err}"
    );
}

/// The generic read-only opener reaches the reader for images the
/// writable backend does not take.
#[cfg(feature = "zstd")]
#[test]
fn opened_by_open_image_read_only() {
    let path = std::env::temp_dir().join(format!("fstool-qcow2-open-{}.qcow2", std::process::id()));
    std::fs::write(&path, fixture("zstd_c64k.qcow2")).unwrap();
    let mut dev = fstool::block::open_image_read_only(&path).unwrap();
    check("zstd_c64k.qcow2", dev.as_mut(), &a320());
    let _ = std::fs::remove_file(path);
}
