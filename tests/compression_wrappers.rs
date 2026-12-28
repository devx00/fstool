//! Whole-file compression wrappers: every codec an image can be shipped
//! in opens through `block::open_image_maybe_compressed*` and yields the
//! original image, byte for byte.
//!
//! Fixtures are written by the reference command-line tools around two
//! images already in `tests/` — `erofs_plain.img` (4096 bytes) and
//! `minix_v3_4k.img` (196608 bytes, several decoder windows) — by
//! `tests/compression_mkfixtures.sh`:
//!
//!   gzip 1.14, xz 5.8.4 (also `--format=lzma`), bzip2 1.0.8, zstd 1.5.7,
//!   lz4 1.10.0 (frame and `-l` legacy), brotli 1.2.1, lzip 1.25, macOS
//!   `/usr/bin/compress`.
//!
//! Hand-derived (no obtainable tool writes them): `compression_v0.lz`, an
//! lzip version-0 member (the v1 fixture with the version byte cleared
//! and the member-size field cut off its trailer), `compression_sized.lzma`
//! (the xz-written `.lzma` with the header's size field filled in), and the
//! skippable frames spliced between zstd / LZ4 frames with `printf`.
//!
//! Needs every wrapper codec feature; the gzip-wrapped qcow2 test also
//! needs `qcow2` (its fixture, `qcow2_read_c64k.qcow2.gz`, is qemu-img's).

#![cfg(all(
    feature = "gzip",
    feature = "xz",
    feature = "lzma",
    feature = "lz4",
    feature = "zstd",
    feature = "bzip2",
    feature = "brotli",
    feature = "lzip",
    feature = "compress"
))]

use fstool::block::{
    BlockDevice, CompressedOpenOpts, open_image_maybe_compressed,
    open_image_maybe_compressed_read_only, open_image_maybe_compressed_with,
};
use fstool::compression::{self, Algo};
use std::io::{Read, SeekFrom};
use std::path::{Path, PathBuf};

const SMALL: &str = "erofs_plain.img";
const BIG: &str = "minix_v3_4k.img";

/// Every fixture: file, codec, the image it wraps.
const FIXTURES: &[(&str, Algo, &str)] = &[
    ("compression_small.gz", Algo::Gzip, SMALL),
    ("compression_big.gz", Algo::Gzip, BIG),
    ("compression_multi.gz", Algo::Gzip, SMALL),
    ("compression_padded.gz", Algo::Gzip, SMALL),
    ("compression_small.xz", Algo::Xz, SMALL),
    ("compression_big.xz", Algo::Xz, BIG),
    ("compression_multi.xz", Algo::Xz, SMALL),
    ("compression_small.bz2", Algo::Bzip2, SMALL),
    ("compression_big.bz2", Algo::Bzip2, BIG),
    ("compression_multi.bz2", Algo::Bzip2, SMALL),
    ("compression_small.zst", Algo::Zstd, SMALL),
    ("compression_big.zst", Algo::Zstd, BIG),
    ("compression_multi.zst", Algo::Zstd, SMALL),
    ("compression_small.lz4", Algo::Lz4, SMALL),
    ("compression_big.lz4", Algo::Lz4, BIG),
    ("compression_multi.lz4", Algo::Lz4, SMALL),
    ("compression_legacy.lz4", Algo::Lz4, SMALL),
    ("compression_big_legacy.lz4", Algo::Lz4, BIG),
    ("compression_multi_legacy.lz4", Algo::Lz4, SMALL),
    ("compression_mixed.lz4", Algo::Lz4, SMALL),
    ("compression_skip_first.lz4", Algo::Lz4, SMALL),
    ("compression_small.lzma", Algo::Lzma, SMALL),
    ("compression_big.lzma", Algo::Lzma, BIG),
    ("compression_sized.lzma", Algo::Lzma, SMALL),
    ("compression_small.Z", Algo::Compress, SMALL),
    ("compression_b12.Z", Algo::Compress, SMALL),
    ("compression_big.Z", Algo::Compress, BIG),
    ("compression_small.br", Algo::Brotli, SMALL),
    ("compression_big.br", Algo::Brotli, BIG),
    ("compression_small.lz", Algo::Lzip, SMALL),
    ("compression_big.lz", Algo::Lzip, BIG),
    ("compression_multi.lz", Algo::Lzip, SMALL),
    ("compression_members.lz", Algo::Lzip, BIG),
    ("compression_trailing.lz", Algo::Lzip, SMALL),
    ("compression_v0.lz", Algo::Lzip, SMALL),
];

fn path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(name)
}

fn load(name: &str) -> Vec<u8> {
    let p = path(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn device_bytes(dev: &mut dyn BlockDevice) -> Vec<u8> {
    let mut out = vec![0u8; usize::try_from(dev.total_size()).unwrap()];
    dev.seek(SeekFrom::Start(0)).unwrap();
    dev.read_exact(&mut out).unwrap();
    out
}

/// A scratch copy of `bytes` under a chosen file name.
fn staged(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.path().join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

#[test]
fn every_fixture_opens_to_the_original_image() {
    for &(name, algo, source) in FIXTURES {
        let want = load(source);
        let p = path(name);
        assert_eq!(
            compression::detect_path(&p).unwrap(),
            Some(algo),
            "{name}: detection"
        );
        let mut dev = open_image_maybe_compressed(&p).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(dev.total_size(), want.len() as u64, "{name}: size");
        assert!(device_bytes(dev.as_mut()) == want, "{name}: content");
        let mut ro = open_image_maybe_compressed_read_only(&p).unwrap();
        assert!(
            device_bytes(ro.as_mut()) == want,
            "{name}: read-only content"
        );
    }
}

/// The compress fixture written with 9-bit codes wraps the first 1500
/// bytes of the small image (the generator's first half).
#[test]
fn compress_nine_bit_codes() {
    let mut dev = open_image_maybe_compressed(&path("compression_b9.Z")).unwrap();
    assert!(device_bytes(dev.as_mut()) == load(SMALL)[..1500]);
}

/// Content decides, not the name: every magic-bearing fixture is found
/// under a neutral name and under a *wrong* compressed extension.
#[test]
fn detection_is_by_magic_before_extension() {
    let dir = scratch();
    for &(name, algo, source) in FIXTURES {
        if algo == Algo::Brotli {
            continue;
        }
        let bytes = load(name);
        let wrong = if algo == Algo::Gzip { "x.xz" } else { "x.gz" };
        for staged_name in ["image.bin", wrong, "x.br"] {
            let p = staged(&dir, staged_name, &bytes);
            assert_eq!(
                compression::detect_path(&p).unwrap(),
                Some(algo),
                "{name} as {staged_name}"
            );
            let mut dev = open_image_maybe_compressed(&p).unwrap();
            assert!(
                device_bytes(dev.as_mut()) == load(source),
                "{name} as {staged_name}"
            );
        }
    }
}

/// A plain image whose name merely looks compressed is opened as it is.
#[test]
fn plain_image_with_a_compressed_name_stays_plain() {
    let dir = scratch();
    let plain = load(SMALL);
    for name in [
        "a.gz", "a.xz", "a.bz2", "a.zst", "a.lz4", "a.lz", "a.Z", "a.img",
    ] {
        let p = staged(&dir, name, &plain);
        assert_eq!(compression::detect_path(&p).unwrap(), None, "{name}");
        let mut dev = open_image_maybe_compressed(&p).unwrap();
        assert!(device_bytes(dev.as_mut()) == plain, "{name}");
    }
    // A name that does not exist yet is judged by its extension (output
    // names), and the magic-less formats are still chosen by name.
    assert_eq!(
        compression::detect_path(&dir.path().join("new.tar.lz")).unwrap(),
        Some(Algo::Lzip)
    );
    assert_eq!(
        compression::detect_path(&staged(&dir, "b.lzma", &plain)).unwrap(),
        Some(Algo::Lzma)
    );
}

/// Brotli has no magic: never guessed from content, opened by its `.br`
/// name or by an explicit `Algo`.
#[test]
fn brotli_needs_the_name_or_an_explicit_choice() {
    let dir = scratch();
    let packed = load("compression_small.br");
    let p = staged(&dir, "blob.bin", &packed);
    assert_eq!(compression::detect_path(&p).unwrap(), None);
    assert_eq!(compression::detect_magic(&packed), None);
    // Unguessed, it is served as the raw (still compressed) bytes.
    let mut raw = open_image_maybe_compressed(&p).unwrap();
    assert!(device_bytes(raw.as_mut()) == packed);
    let mut dev =
        open_image_maybe_compressed_with(&p, CompressedOpenOpts::new().algo(Algo::Brotli)).unwrap();
    assert!(device_bytes(dev.as_mut()) == load(SMALL));
}

/// The explicit choice overrides detection for every codec, and a wrong
/// choice is an error rather than garbage.
#[test]
fn explicit_algo_overrides_detection() {
    let dir = scratch();
    for &(name, algo, source) in FIXTURES {
        let p = staged(&dir, "noext", &load(name));
        let mut dev = open_image_maybe_compressed_with(&p, CompressedOpenOpts::new().algo(algo))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(device_bytes(dev.as_mut()) == load(source), "{name}");
    }
    let p = path("compression_small.gz");
    for wrong in [
        Algo::Xz,
        Algo::Zstd,
        Algo::Lz4,
        Algo::Bzip2,
        Algo::Lzip,
        Algo::Compress,
    ] {
        assert!(
            open_image_maybe_compressed_with(&p, CompressedOpenOpts::new().algo(wrong)).is_err(),
            "{wrong:?}"
        );
    }
}

/// The size limit: exactly the decoded size passes, one byte less fails,
/// for every codec and framing.
#[test]
fn size_limit_is_exact() {
    for &(name, algo, source) in FIXTURES {
        let p = path(name);
        let size = load(source).len() as u64;
        let ok = compression::decompress_to_memory_limited(&p, algo, size)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(ok.len() as u64, size, "{name}");
        for limit in [size - 1, size / 2, 1, 0] {
            let err = compression::decompress_to_memory_limited(&p, algo, limit)
                .expect_err(&format!("{name} under limit {limit}"));
            assert!(
                matches!(err, fstool::Error::InvalidImage(_)),
                "{name}: {err}"
            );
        }
        let opts = CompressedOpenOpts::new().max_decompressed(size - 1);
        assert!(
            open_image_maybe_compressed_with(&p, opts).is_err(),
            "{name}"
        );
    }
}

/// A decompression bomb (64 MiB of zeros in 2 KiB) fails at the limit
/// without the output ever being allocated.
#[test]
fn bomb_fails_at_the_limit() {
    let p = path("compression_bomb.zst");
    let opts = CompressedOpenOpts::new().max_decompressed(1 << 20);
    let err = open_image_maybe_compressed_with(&p, opts)
        .err()
        .expect("bomb must not open");
    let msg = err.to_string();
    assert!(matches!(err, fstool::Error::InvalidImage(_)), "{msg}");
    assert!(msg.contains("limit"), "{msg}");
    // The same stream is fine when the caller allows its size.
    let opts = CompressedOpenOpts::new().max_decompressed(64 << 20);
    let dev = open_image_maybe_compressed_with(&p, opts).unwrap();
    assert_eq!(dev.total_size(), 64 << 20);

    // An in-memory gzip bomb through the reader entry point.
    let zeros = vec![0u8; 8 << 20];
    let gz = compression::compress(Algo::Gzip, &zeros).unwrap();
    assert!(gz.len() < 64 * 1024);
    assert!(compression::decompress_reader_limited(gz.as_slice(), Algo::Gzip, 1 << 20).is_err());
    assert!(
        compression::decompress_reader_limited(gz.as_slice(), Algo::Gzip, 8 << 20).unwrap()
            == zeros
    );
}

/// A compressed container is re-probed after decompression: a
/// gzip-wrapped qcow2 opens as its guest disk, not as the qcow2 file.
#[cfg(feature = "qcow2")]
#[test]
fn gzip_wrapped_qcow2_opens_as_its_guest_disk() {
    use fstool::block::{MemoryBackend, qcow2};
    let p = path("qcow2_read_c64k.qcow2.gz");
    let container =
        compression::decompress(Algo::Gzip, &load("qcow2_read_c64k.qcow2.gz"), 64 << 20).unwrap();
    assert_eq!(&container[..4], b"QFI\xfb");
    // The guest disk as the qcow2 reader itself serves it.
    let mut reference =
        qcow2::open(Box::new(MemoryBackend::from_bytes(container.clone()))).unwrap();
    let want = device_bytes(&mut reference);
    assert_ne!(want.len(), container.len());

    for mut dev in [
        open_image_maybe_compressed(&p).unwrap(),
        open_image_maybe_compressed_read_only(&p).unwrap(),
        open_image_maybe_compressed_with(&p, CompressedOpenOpts::new().max_decompressed(64 << 20))
            .unwrap(),
    ] {
        assert_eq!(dev.total_size(), want.len() as u64);
        assert!(device_bytes(dev.as_mut()) == want);
    }
    // The same container under other wrappers, written by this crate.
    let dir = scratch();
    for algo in [Algo::Xz, Algo::Zstd, Algo::Bzip2] {
        let packed = compression::compress(algo, &container).unwrap();
        let p = staged(&dir, "disk.qcow2.wrapped", &packed);
        let mut dev = open_image_maybe_compressed(&p).unwrap();
        assert!(device_bytes(dev.as_mut()) == want, "{algo:?}");
    }
}

/// A reader that hands out one byte per call: decoders must cope with
/// any input fragmentation.
struct Trickle<'a>(&'a [u8]);

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match (self.0.split_first(), buf.first_mut()) {
            (Some((b, rest)), Some(slot)) => {
                *slot = *b;
                self.0 = rest;
                Ok(1)
            }
            _ => Ok(0),
        }
    }
}

#[test]
fn fragmented_input_and_tiny_output_buffers() {
    for &(name, algo, source) in FIXTURES {
        let packed = load(name);
        let want = load(source);
        let got = compression::decompress_reader_limited(Trickle(&packed), algo, 1 << 20)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(got == want, "{name}: trickled input");

        // The block API takes the same streams from a slice (its LZ4 is
        // the raw block format, not a file wrapper).
        if algo != Algo::Lz4 {
            let got = compression::decompress(algo, &packed, want.len())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(got == want, "{name}: block API");
        }
    }
    // The streaming readers of the codecs this module frames itself,
    // drained through a 7-byte buffer.
    for name in [
        "compression_mixed.lz4",
        "compression_big_legacy.lz4",
        "compression_members.lz",
        "compression_big.Z",
        "compression_big.br",
    ] {
        let &(_, algo, source) = FIXTURES.iter().find(|f| f.0 == name).unwrap();
        let packed = load(name);
        let mut r = compression::make_reader(algo, packed.as_slice()).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 7];
        loop {
            let n = r.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert!(got == load(source), "{name}");
    }
}

/// compcol has encoders for `.Z` and brotli: what this crate writes, the
/// reference-compatible decoder reads back, across several windows.
#[test]
fn compress_and_brotli_round_trip() {
    let mut plain = load(BIG);
    plain.extend((0..200_000u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8));
    for algo in [Algo::Compress, Algo::Brotli] {
        let packed = compression::compress(algo, &plain).unwrap();
        let back = compression::decompress(algo, &packed, plain.len()).unwrap();
        assert!(back == plain, "{algo:?}");
    }
    assert!(matches!(
        compression::compress(Algo::Lzip, b"x"),
        Err(fstool::Error::Unsupported(_))
    ));
}

/// lzip integrity: a flipped data byte or trailer field is an error.
#[test]
fn lzip_trailer_is_verified() {
    let good = load("compression_small.lz");
    let n = good.len();
    // CRC (trailer bytes 0..4), data size (4..12), member size (12..20),
    // and a byte in the middle of the LZMA stream.
    for at in [n - 20, n - 12, n - 8, n / 2] {
        let mut bad = good.clone();
        bad[at] ^= 0x40;
        assert!(
            compression::decompress(Algo::Lzip, &bad, 1 << 20).is_err(),
            "flip at {at}"
        );
    }
    // A trailer cut short is truncation even where the lost bytes are
    // zeros (the high bytes of the member size), in v1 and v0 alike.
    for name in ["compression_small.lz", "compression_v0.lz"] {
        let whole = load(name);
        for cut in 1..=24 {
            assert!(
                compression::decompress(Algo::Lzip, &whole[..whole.len() - cut], 1 << 20).is_err(),
                "{name} minus {cut}"
            );
        }
    }
    // Version 2 does not exist.
    let mut bad = good.clone();
    bad[4] = 2;
    assert!(compression::decompress(Algo::Lzip, &bad, 1 << 20).is_err());
}

/// Corrupt input never panics, hangs or allocates past the limit:
/// truncation at many points and byte flips across each small fixture.
#[test]
fn truncation_and_corruption_never_panic() {
    const LIMIT: u64 = 1 << 20;
    for &(name, algo, source) in FIXTURES {
        if source != SMALL {
            continue;
        }
        let good = load(name);
        let step = (good.len() / 97).max(1);
        for cut in (0..good.len()).step_by(step).chain(0..good.len().min(24)) {
            if let Ok(out) = compression::decompress_reader_limited(&good[..cut], algo, LIMIT) {
                assert!(out.len() as u64 <= LIMIT, "{name} cut {cut}");
            }
        }
        for at in 0..good.len() {
            for mask in [0x01u8, 0x80, 0xFF] {
                let mut bad = good.clone();
                bad[at] ^= mask;
                if let Ok(out) = compression::decompress_reader_limited(bad.as_slice(), algo, LIMIT)
                {
                    assert!(out.len() as u64 <= LIMIT, "{name} flip {at}");
                }
            }
        }
        // Every codec over bytes that are not its stream at all.
        for other in [
            Algo::Gzip,
            Algo::Zlib,
            Algo::Xz,
            Algo::Lzma,
            Algo::Lz4,
            Algo::Zstd,
            Algo::Bzip2,
            Algo::Lzip,
            Algo::Compress,
            Algo::Brotli,
        ] {
            if let Ok(out) = compression::decompress_reader_limited(good.as_slice(), other, LIMIT) {
                assert!(out.len() as u64 <= LIMIT, "{name} as {other:?}");
            }
        }
    }
    // Empty input is an error (or an empty image), never a panic.
    for algo in [
        Algo::Gzip,
        Algo::Xz,
        Algo::Lzma,
        Algo::Lz4,
        Algo::Zstd,
        Algo::Bzip2,
        Algo::Lzip,
        Algo::Compress,
        Algo::Brotli,
    ] {
        let _ = compression::decompress_reader_limited(&[][..], algo, LIMIT);
    }
}

/// The same re-probe for a VMDK: `qcow2_read_chain_base.vmdk.gz` (written
/// by qemu-img for the qcow2 tests) opens as the disk the VMDK reader
/// serves, not as the VMDK file.
#[cfg(feature = "vmdk")]
#[test]
fn gzip_wrapped_vmdk_opens_as_its_guest_disk() {
    use fstool::block::{MemoryBackend, vmdk};
    let name = "qcow2_read_chain_base.vmdk.gz";
    let container = compression::decompress(Algo::Gzip, &load(name), 64 << 20).unwrap();
    let mut reference = vmdk::open(Box::new(MemoryBackend::from_bytes(container.clone()))).unwrap();
    let want = device_bytes(&mut reference);
    assert_ne!(want, container);
    let mut dev = open_image_maybe_compressed(&path(name)).unwrap();
    assert_eq!(dev.total_size(), want.len() as u64);
    assert!(device_bytes(dev.as_mut()) == want);
}
