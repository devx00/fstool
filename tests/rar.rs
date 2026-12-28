//! RAR reader tests against archives written by the RARLAB tools.
//!
//! Every `tests/rar_*` fixture comes out of `tests/rar_mkfixtures.sh`, which
//! lists the exact tool versions and command lines:
//!
//! * `rar_v5_*`  — RAR 5 format, RAR 7.20 (macOS arm64); `rar_v5_arm.rar`
//!   by RAR 5.30 (Linux i386 under qemu-user), the last line whose packer
//!   emits the ARM filter.
//! * `rar_v4_*`  — RAR 4 format, RAR 6.24 `-ma4`; `rar_v4_itanium.rar` and
//!   `rar_v4_ppmd_arena.rar` by RAR 4.20, `rar_v4_r393*.rar` by RAR 3.93
//!   (both Linux i386 under qemu-user).
//! * `rar_r15*`  — RAR 1.5 method and cipher, RAR 1.55 for DOS under dosbox.
//! * `rar_r20*`  — RAR 2.0 method, multimedia mode and cipher, RAR 2.50 for
//!   DOS under dosbox.
//!
//! The inputs are generated here (`inputs()`); the script obtains them with
//! `RAR_INPUT_DIR=… cargo test --test rar -- --ignored dump_inputs`, so each
//! member is compared with its input byte for byte. Reading a member to its
//! end also verifies its stored CRC-32 or BLAKE2sp.
//!
//! Hand-built pieces (no tool involved): the self-extracting stub in
//! `archive_behind_a_stub` is 4 KiB of `MZ` padding put in front of a
//! fixture, and the damaged archives are fixtures with bytes flipped.
//!
//! Tests that need AES (RAR 3.x/5 passwords) are gated on `rar-aes`.
#![cfg(feature = "rar")]

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use fstool::block::{BlockDevice, MemoryBackend};
use fstool::fs::archive::rar::{RarFs, RarOptions, next_volume_name, probe};
use fstool::fs::{EntryKind, Filesystem};

// ───────────────────────── deterministic inputs ─────────────────────────

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as u32
    }
    fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }
}

const WORDS: &[&str] = &[
    "the",
    "archive",
    "volume",
    "header",
    "packed",
    "window",
    "filter",
    "block",
    "stream",
    "dictionary",
    "literal",
    "distance",
    "length",
    "symbol",
    "table",
    "solid",
    "member",
    "of",
    "and",
    "a",
    "to",
    "in",
    "is",
    "that",
    "firmware",
    "image",
    "sector",
    "checksum",
    "recovery",
    "record",
    "signature",
    "encrypted",
    "password",
    "salt",
    "context",
    "model",
    "order",
    "escape",
    "frequency",
    "range",
    "coder",
    "byte",
    "offset",
    "repeat",
    "previous",
    "next",
];

/// English-looking text: good for LZ and for PPMd.
fn text(seed: u64, len: usize) -> Vec<u8> {
    let mut r = Lcg(seed);
    let mut out = Vec::with_capacity(len + 32);
    while out.len() < len {
        let words = 4 + r.below(12);
        for w in 0..words {
            let word = WORDS[r.below(WORDS.len() as u32) as usize];
            if w == 0 {
                out.push(word.as_bytes()[0].to_ascii_uppercase());
                out.extend_from_slice(&word.as_bytes()[1..]);
            } else {
                out.extend_from_slice(word.as_bytes());
            }
            out.push(if w + 1 == words { b'.' } else { b' ' });
        }
        out.push(if r.below(5) == 0 { b'\n' } else { b' ' });
    }
    out.truncate(len);
    out
}

/// x86-looking code: short opcode runs broken up by CALL/JMP rel32 to a
/// small set of absolute targets, which is what the E8/E9 filters exploit.
fn x86(seed: u64, len: usize) -> Vec<u8> {
    const OPS: &[&[u8]] = &[
        &[0x55],
        &[0x89, 0xE5],
        &[0x83, 0xEC, 0x18],
        &[0x8B, 0x45, 0x08],
        &[0x89, 0x04, 0x24],
        &[0x85, 0xC0],
        &[0x74, 0x0A],
        &[0x31, 0xC0],
        &[0xC9],
        &[0xC3],
        &[0x8D, 0x76, 0x00],
        &[0x50],
        &[0x5D],
    ];
    let mut r = Lcg(seed);
    let targets: Vec<u32> = (0..24).map(|_| 0x1000 + r.below(len as u32)).collect();
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        for _ in 0..1 + r.below(4) {
            out.extend_from_slice(OPS[r.below(OPS.len() as u32) as usize]);
        }
        let op = if r.below(4) == 0 { 0xE9 } else { 0xE8 };
        let target = targets[r.below(targets.len() as u32) as usize];
        let rel = target.wrapping_sub(out.len() as u32 + 5);
        out.push(op);
        out.extend_from_slice(&rel.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// ARM-looking code: 32-bit instructions, a third of them BL to a small
/// set of targets.
fn arm(seed: u64, len: usize) -> Vec<u8> {
    const INSNS: &[u32] = &[
        0xE92D4800, 0xE28DB004, 0xE24DD008, 0xE50B0008, 0xE51B3008, 0xE1A00003, 0xE3A00000,
        0xE24BD004, 0xE8BD8800, 0xE1A01000, 0xE5933000, 0xE3530000, 0x0A000002, 0xE12FFF1E,
    ];
    let mut r = Lcg(seed);
    let targets: Vec<u32> = (0..24).map(|_| r.below(len as u32) & !3).collect();
    let mut out = Vec::with_capacity(len + 4);
    while out.len() < len {
        let word = if r.below(3) == 0 {
            let target = targets[r.below(targets.len() as u32) as usize];
            let rel = target.wrapping_sub(out.len() as u32 + 8) >> 2;
            0xEB00_0000 | (rel & 0x00FF_FFFF)
        } else {
            INSNS[r.below(INSNS.len() as u32) as usize]
        };
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// 16-bit stereo PCM in a WAV container: two slowly varying tones plus a
/// little noise.
fn wav(seed: u64, frames: usize) -> Vec<u8> {
    let mut r = Lcg(seed);
    let data_len = (frames * 4) as u32;
    let mut out = Vec::with_capacity(44 + frames * 4);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&2u16.to_le_bytes()); // channels
    out.extend_from_slice(&22050u32.to_le_bytes());
    out.extend_from_slice(&(22050u32 * 4).to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    // Triangle waves of different periods per channel.
    let tri = |i: usize, period: usize, amp: i32| -> i32 {
        let p = (i % period) as i32;
        let half = (period / 2) as i32;
        let v = if p < half { p } else { period as i32 - p };
        (v * 2 - half) * amp / half
    };
    for i in 0..frames {
        let l = tri(i, 180, 9000) + tri(i, 47, 1500) + r.below(64) as i32 - 32;
        let rr = tri(i, 150, 8000) + tri(i, 61, 2000) + r.below(64) as i32 - 32;
        out.extend_from_slice(&(l as i16).to_le_bytes());
        out.extend_from_slice(&(rr as i16).to_le_bytes());
    }
    out
}

/// A 24-bit BMP: smooth gradients with a little noise.
fn bmp(seed: u64, width: u32, height: u32) -> Vec<u8> {
    let mut r = Lcg(seed);
    let stride = (width * 3).div_ceil(4) * 4;
    let size = 54 + stride * height;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&[0u8; 24]);
    for y in 0..height {
        for x in 0..width {
            let n = r.below(6);
            out.push(((x * 2 + y + n) & 0xFF) as u8);
            out.push(((x + y * 2 + n) & 0xFF) as u8);
            out.push((((x * 3 + y * 3 + n) / 2) & 0xFF) as u8);
        }
        out.resize(out.len() + (stride - width * 3) as usize, 0);
    }
    out
}

/// Itanium-looking code: 16-byte bundles whose template selects slots
/// carrying a 20-bit branch field.
fn itanium(seed: u64, len: usize) -> Vec<u8> {
    let mut r = Lcg(seed);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let mut bundle = [0u8; 16];
        for b in bundle.iter_mut() {
            *b = r.below(8) as u8 * 17;
        }
        bundle[0] = (bundle[0] & 0xE0) | [0x10, 0x11, 0x12, 0x16, 0x18][r.below(5) as usize];
        // Operation type 5 in the last slot's top four bits.
        bundle[15] = (bundle[15] & 0x0F) | 0x50;
        out.extend_from_slice(&bundle);
    }
    out.truncate(len);
    out
}

fn random(seed: u64, len: usize) -> Vec<u8> {
    let mut r = Lcg(seed);
    (0..len).map(|_| (r.next() >> 8) as u8).collect()
}

const LONG_NAME: &str = "long-name-0123456789-abcdefghijklmnopqrstuvwxyz-0123456789-abcdefghijklmnopqrstuvwxyz-0123456789-abcdefghijklmnopqrstuvwxyz.txt";
const UNICODE_NAME: &str = "ünï-日本語-имя.txt";

/// Every input file of the fixture set, by archive path.
fn inputs() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("text.txt", text(1, 6_000)),
        ("x86.bin", x86(2, 6_000)),
        ("random.bin", random(7, 2_000)),
        ("empty", Vec::new()),
        ("code.bin", x86(14, 20_000)),
        ("arm.bin", arm(3, 65_536)),
        ("audio.wav", wav(4, 3_000)),
        ("image.bmp", bmp(5, 64, 48)),
        ("itanium.bin", itanium(6, 8_000)),
        ("dir/sub/deep.txt", text(8, 2_500)),
        ("dir/second.txt", text(9, 4_000)),
        (LONG_NAME, text(10, 700)),
        (UNICODE_NAME, text(11, 900)),
        ("big.bin", x86(13, 150_000)),
    ]
}

fn input(name: &str) -> Vec<u8> {
    inputs()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("no input {name}"))
        .1
}

/// Writes the inputs for `tests/rar_mkfixtures.sh`:
/// `RAR_INPUT_DIR=/some/dir cargo test --test rar -- --ignored dump_inputs`
#[test]
#[ignore]
fn dump_inputs() {
    let dir = std::env::var("RAR_INPUT_DIR").expect("RAR_INPUT_DIR");
    for (name, data) in inputs() {
        let path = Path::new(&dir).join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }
}

// ───────────────────────────── helpers ─────────────────────────────

const PW: &str = "secret";
/// 2021-03-04 05:06:08 UTC, the mtime the script gives every input.
const MTIME: u32 = 1_614_834_368;
/// 2020-01-02 03:04:05 UTC, set on two entries of the link tree.
const OLD_MTIME: u32 = 1_577_934_245;

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(format!("rar_{name}"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn dev_from(bytes: &[u8]) -> MemoryBackend {
    let mut dev = MemoryBackend::new(bytes.len().max(1) as u64);
    dev.write_at(0, bytes).unwrap();
    dev
}

/// Open a set of volumes (the first one is the device, the rest go in as
/// extra volumes in the order given).
fn open_set(vols: &[Vec<u8>], password: Option<&str>) -> fstool::Result<(MemoryBackend, RarFs)> {
    let mut first = dev_from(&vols[0]);
    let volumes: Vec<Box<dyn BlockDevice>> = vols[1..]
        .iter()
        .map(|v| Box::new(dev_from(v)) as Box<dyn BlockDevice>)
        .collect();
    let fs = RarFs::open_with(
        &mut first,
        RarOptions {
            password: password.map(str::to_owned),
            volumes,
            ..RarOptions::default()
        },
    )?;
    Ok((first, fs))
}

fn open_one(name: &str, password: Option<&str>) -> fstool::Result<(MemoryBackend, RarFs)> {
    open_set(&[fixture(name)], password)
}

/// The fixtures of a volume set, found by following the naming scheme
/// from its first volume.
fn volume_set(first: &str, new_numbering: bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut name = first.to_owned();
    loop {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(format!("rar_{name}"));
        match std::fs::read(path) {
            Ok(v) => out.push(v),
            Err(_) => break,
        }
        name = next_volume_name(&name, new_numbering).unwrap();
    }
    assert!(out.len() > 1, "{first}: expected several volumes");
    out
}

fn read_all(fs: &mut RarFs, dev: &mut dyn BlockDevice, path: &str) -> fstool::Result<Vec<u8>> {
    let mut r = fs.read_file(dev, Path::new(path))?;
    let mut out = Vec::new();
    r.read_to_end(&mut out).map_err(fstool::Error::from)?;
    Ok(out)
}

/// Every non-directory under `dir`, recursively, as archive paths.
fn walk(fs: &mut RarFs, dev: &mut dyn BlockDevice, dir: &str, out: &mut Vec<String>) {
    for e in fs.list(dev, Path::new(dir)).unwrap() {
        assert!(e.name != "." && e.name != "..");
        let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
        match e.kind {
            EntryKind::Dir => walk(fs, dev, &path, out),
            _ => out.push(path),
        }
    }
}

/// Check that the opened archive holds exactly `members` (archive path,
/// input name) and that each reads back as its input: in order, with
/// matching sizes, then again in reverse order (so solid chains are also
/// entered from the middle).
fn check_members(fs: &mut RarFs, dev: &mut dyn BlockDevice, members: &[(&str, &str)]) {
    let mut found = Vec::new();
    walk(fs, dev, "/", &mut found);
    found.sort();
    let mut want: Vec<String> = members.iter().map(|(p, _)| (*p).to_owned()).collect();
    want.sort();
    assert_eq!(found, want);
    for (path, name) in members {
        let exp = input(name);
        let got = read_all(fs, dev, path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(got.len(), exp.len(), "{path}: length");
        assert!(got == exp, "{path}: content differs");
        let attrs = fs.getattr(dev, Path::new(path)).unwrap();
        assert_eq!(attrs.size, exp.len() as u64, "{path}: size");
        assert_eq!(attrs.kind, EntryKind::Regular, "{path}: kind");
    }
    for (path, name) in members.iter().rev() {
        let got = read_all(fs, dev, path).unwrap_or_else(|e| panic!("{path} (re-read): {e}"));
        assert!(got == input(name), "{path}: content differs on re-read");
    }
}

fn check(fixture_name: &str, password: Option<&str>, members: &[(&str, &str)]) {
    let (mut dev, mut fs) =
        open_one(fixture_name, password).unwrap_or_else(|e| panic!("{fixture_name}: {e}"));
    check_members(&mut fs, &mut dev, members);
}

const BASIC: &[(&str, &str)] = &[
    ("/text.txt", "text.txt"),
    ("/x86.bin", "x86.bin"),
    ("/random.bin", "random.bin"),
    ("/empty", "empty"),
];
const DOS_BASIC: &[(&str, &str)] = &[
    ("/TEXT.TXT", "text.txt"),
    ("/X86.BIN", "x86.bin"),
    ("/RANDOM.BIN", "random.bin"),
    ("/EMPTY", "empty"),
];
const MIXED: &[(&str, &str)] = &[
    ("/text.txt", "text.txt"),
    ("/x86.bin", "x86.bin"),
    ("/random.bin", "random.bin"),
    ("/audio.wav", "audio.wav"),
    ("/image.bmp", "image.bmp"),
    ("/dir/sub/deep.txt", "dir/sub/deep.txt"),
    ("/dir/second.txt", "dir/second.txt"),
];
const DOS_MIXED: &[(&str, &str)] = &[
    ("/TEXT.TXT", "text.txt"),
    ("/X86.BIN", "x86.bin"),
    ("/AUDIO.WAV", "audio.wav"),
    ("/IMAGE.BMP", "image.bmp"),
    ("/DIR/SUB/DEEP.TXT", "dir/sub/deep.txt"),
    ("/DIR/SECOND.TXT", "dir/second.txt"),
];
const SOLID: &[(&str, &str)] = &[
    ("/text.txt", "text.txt"),
    ("/x86.bin", "x86.bin"),
    ("/audio.wav", "audio.wav"),
    ("/image.bmp", "image.bmp"),
    ("/dir/sub/deep.txt", "dir/sub/deep.txt"),
    ("/dir/second.txt", "dir/second.txt"),
];
#[cfg(feature = "rar-aes")]
const TEXT_X86_DIR: &[(&str, &str)] = &[
    ("/text.txt", "text.txt"),
    ("/x86.bin", "x86.bin"),
    ("/dir/sub/deep.txt", "dir/sub/deep.txt"),
    ("/dir/second.txt", "dir/second.txt"),
];

// ───────────────────────────── methods ─────────────────────────────

#[test]
fn rar5_methods_m0_to_m5() {
    for m in 0..=5 {
        check(&format!("v5_m{m}.rar"), None, BASIC);
    }
    let (_, fs) = open_one("v5_m3.rar", None).unwrap();
    let info = fs.info();
    assert_eq!(info.format, 5);
    assert!(!info.solid && !info.multi_volume && !info.encrypted_headers);
    assert!(!info.missing_volumes);
    assert_eq!(info.offset, 0);
}

#[test]
fn rar4_methods_m0_to_m5() {
    for m in 0..=5 {
        check(&format!("v4_m{m}.rar"), None, BASIC);
    }
    let (_, fs) = open_one("v4_m3.rar", None).unwrap();
    assert_eq!(fs.info().format, 4);
    // A RAR 3.x era encoder.
    check("v4_r393.rar", None, BASIC);
}

#[test]
fn rar15_methods() {
    for m in [0, 1, 3, 5] {
        check(&format!("r15m{m}.rar"), None, DOS_BASIC);
    }
}

#[test]
fn rar20_methods() {
    for m in [0, 1, 3, 5] {
        check(&format!("r20m{m}.rar"), None, DOS_BASIC);
    }
}

#[test]
fn rar20_multimedia_mode() {
    check(
        "r20mm.rar",
        None,
        &[
            ("/AUDIO.WAV", "audio.wav"),
            ("/IMAGE.BMP", "image.bmp"),
            ("/TEXT.TXT", "text.txt"),
        ],
    );
    // Audio blocks and LZ blocks interleaved in one solid chain.
    check(
        "r20mms.rar",
        None,
        &[
            ("/AUDIO.WAV", "audio.wav"),
            ("/IMAGE.BMP", "image.bmp"),
            ("/TEXT.TXT", "text.txt"),
            ("/X86.BIN", "x86.bin"),
        ],
    );
}

#[test]
fn solid_archives() {
    check("v5_solid.rar", None, SOLID);
    check("v4_solid.rar", None, SOLID);
    check("r15sol.rar", None, DOS_MIXED);
    check("r20sol.rar", None, DOS_MIXED);
    for name in ["v5_solid.rar", "v4_solid.rar", "r15sol.rar", "r20sol.rar"] {
        let (_, fs) = open_one(name, None).unwrap();
        assert!(fs.info().solid, "{name}");
    }
}

#[test]
fn rar5_filters() {
    // x86 E8 and delta; the method fixtures carry E8E9.
    check(
        "v5_filters.rar",
        None,
        &[
            ("/code.bin", "code.bin"),
            ("/audio.wav", "audio.wav"),
            ("/image.bmp", "image.bmp"),
        ],
    );
    check("v5_e8.rar", None, &[("/code.bin", "code.bin")]);
    check("v5_arm.rar", None, &[("/arm.bin", "arm.bin")]);
}

#[test]
fn rar4_filters() {
    check(
        "v4_filters.rar",
        None,
        &[
            ("/code.bin", "code.bin"),
            ("/audio.wav", "audio.wav"),
            ("/image.bmp", "image.bmp"),
        ],
    );
    check("v4_e8.rar", None, &[("/code.bin", "code.bin")]);
    check(
        "v4_delta.rar",
        None,
        &[("/audio.wav", "audio.wav"), ("/image.bmp", "image.bmp")],
    );
    check("v4_rgb.rar", None, &[("/image.bmp", "image.bmp")]);
    check("v4_itanium.rar", None, &[("/itanium.bin", "itanium.bin")]);
}

#[test]
fn rar4_ppmd() {
    let text_dir: &[(&str, &str)] = &[
        ("/text.txt", "text.txt"),
        ("/dir/sub/deep.txt", "dir/sub/deep.txt"),
        ("/dir/second.txt", "dir/second.txt"),
    ];
    check("v4_ppmd.rar", None, text_dir);
    check("v4_r393_ppmd.rar", None, text_dir);
    check(
        "v4_ppmd_solid.rar",
        None,
        &[
            ("/text.txt", "text.txt"),
            ("/dir/sub/deep.txt", "dir/sub/deep.txt"),
            ("/dir/second.txt", "dir/second.txt"),
            ("/audio.wav", "audio.wav"),
        ],
    );
    // Order 32 in a 1 MiB arena: the model runs out of memory and restarts.
    check("v4_ppmd_arena.rar", None, &[("/big.bin", "big.bin")]);
}

// ───────────────────────────── metadata ─────────────────────────────

#[test]
fn long_and_unicode_names() {
    for name in ["v5_names.rar", "v4_names.rar"] {
        let (mut dev, mut fs) = open_one(name, None).unwrap();
        let long = format!("/{LONG_NAME}");
        let uni = format!("/{UNICODE_NAME}");
        check_members(
            &mut fs,
            &mut dev,
            &[(&long, LONG_NAME), (&uni, UNICODE_NAME)],
        );
    }
}

#[test]
fn file_attributes() {
    for name in ["v5_m3.rar", "v4_m3.rar", "r15m3.rar", "r20m3.rar"] {
        let (mut dev, mut fs) = open_one(name, None).unwrap();
        for e in fs.list(&mut dev, Path::new("/")).unwrap() {
            let a = fs
                .getattr(&mut dev, Path::new(&format!("/{}", e.name)))
                .unwrap();
            assert_eq!(a.mtime, MTIME, "{name}: {}", e.name);
            assert_eq!(a.mode & 0o777, 0o644, "{name}: {}", e.name);
            assert_eq!(a.nlink, 1);
            assert_eq!(a.size, e.size);
            assert!(a.inode != 0 && a.inode == e.inode);
        }
        let root = fs.getattr(&mut dev, Path::new("/")).unwrap();
        assert_eq!(root.kind, EntryKind::Dir);
        assert!(fs.getattr(&mut dev, Path::new("/nope")).is_err());
        assert!(fs.read_file(&mut dev, Path::new("/nope")).is_err());
    }
}

/// `tree/` of the script: symlinks, a hard link, a duplicate file, modes
/// and times, packed with `-ol -oh -oi:1000 -ow -tsm -tsc -tsa`.
#[test]
fn rar5_links_and_attributes() {
    let (mut dev, mut fs) = open_one("v5_links.rar", None).unwrap();
    let text = input("text.txt");

    for (path, target) in [
        ("/link-to-text", "text.txt"),
        ("/link-to-dir", "dir/sub"),
        ("/dangling", "../nowhere/missing"),
    ] {
        let a = fs.getattr(&mut dev, Path::new(path)).unwrap();
        assert_eq!(a.kind, EntryKind::Symlink, "{path}");
        assert_eq!(
            fs.read_symlink(&mut dev, Path::new(path)).unwrap(),
            Path::new(target),
            "{path}"
        );
        assert!(fs.read_file(&mut dev, Path::new(path)).is_err());
    }
    assert!(fs.read_symlink(&mut dev, Path::new("/text.txt")).is_err());

    // The hard link and its target are one inode with two names.
    let a = fs.getattr(&mut dev, Path::new("/text.txt")).unwrap();
    let b = fs.getattr(&mut dev, Path::new("/hard-to-text")).unwrap();
    assert_eq!((a.nlink, b.nlink), (2, 2));
    assert_eq!(a.inode, b.inode);
    assert_eq!((a.size, b.size), (6000, 6000));
    assert_eq!((a.kind, b.kind), (EntryKind::Regular, EntryKind::Regular));
    let listed: Vec<_> = fs
        .list(&mut dev, Path::new("/"))
        .unwrap()
        .into_iter()
        .filter(|e| e.name == "text.txt" || e.name == "hard-to-text")
        .map(|e| (e.inode, e.size))
        .collect();
    assert_eq!(listed, [(a.inode, 6000), (a.inode, 6000)]);
    assert!(read_all(&mut fs, &mut dev, "/text.txt").unwrap() == text);
    assert!(read_all(&mut fs, &mut dev, "/hard-to-text").unwrap() == text);

    // The duplicate is stored as a reference to the first copy.
    let c = fs
        .getattr(&mut dev, Path::new("/copy-of-text.txt"))
        .unwrap();
    assert_eq!((c.kind, c.size, c.nlink), (EntryKind::Regular, 6000, 1));
    assert!(read_all(&mut fs, &mut dev, "/copy-of-text.txt").unwrap() == text);

    // Modes and times.
    assert_eq!(a.mode & 0o7777, 0o644);
    assert_eq!(a.mtime, OLD_MTIME);
    assert_eq!(a.atime, OLD_MTIME);
    assert!(a.ctime > MTIME);
    let second = fs.getattr(&mut dev, Path::new("/dir/second.txt")).unwrap();
    assert_eq!(second.mode & 0o7777, 0o600);
    assert_eq!(second.mtime, MTIME);
    let deep = fs
        .getattr(&mut dev, Path::new("/dir/sub/deep.txt"))
        .unwrap();
    assert_eq!(deep.mode & 0o7777, 0o755);
    let dir = fs.getattr(&mut dev, Path::new("/dir")).unwrap();
    assert_eq!((dir.kind, dir.mode & 0o7777), (EntryKind::Dir, 0o755));
    assert_eq!(dir.mtime, OLD_MTIME);
    let sub = fs.getattr(&mut dev, Path::new("/dir/sub")).unwrap();
    assert_eq!(sub.kind, EntryKind::Dir);

    let mut names: Vec<_> = fs
        .list(&mut dev, Path::new("/dir"))
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.kind))
        .collect();
    names.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        names,
        [
            ("second.txt".to_owned(), EntryKind::Regular),
            ("sub".to_owned(), EntryKind::Dir)
        ]
    );
    assert!(read_all(&mut fs, &mut dev, "/dir/second.txt").unwrap() == input("dir/second.txt"));
    assert!(read_all(&mut fs, &mut dev, "/dir/sub/deep.txt").unwrap() == input("dir/sub/deep.txt"));
}

/// The same tree in RAR 4 format (`-ol -ow -tsm -tsc -tsa`): symlinks are
/// members whose data is the target; the format has no hard links, so the
/// linked file is simply stored twice.
#[test]
fn rar4_links_and_attributes() {
    let (mut dev, mut fs) = open_one("v4_links.rar", None).unwrap();
    let text = input("text.txt");
    for (path, target) in [
        ("/link-to-text", "text.txt"),
        ("/link-to-dir", "dir/sub"),
        ("/dangling", "../nowhere/missing"),
    ] {
        let a = fs.getattr(&mut dev, Path::new(path)).unwrap();
        assert_eq!(a.kind, EntryKind::Symlink, "{path}");
        assert_eq!(
            fs.read_symlink(&mut dev, Path::new(path)).unwrap(),
            Path::new(target),
            "{path}"
        );
    }
    for path in ["/text.txt", "/hard-to-text", "/copy-of-text.txt"] {
        assert!(read_all(&mut fs, &mut dev, path).unwrap() == text, "{path}");
        let a = fs.getattr(&mut dev, Path::new(path)).unwrap();
        assert_eq!((a.kind, a.size, a.nlink), (EntryKind::Regular, 6000, 1));
    }
    let a = fs.getattr(&mut dev, Path::new("/text.txt")).unwrap();
    assert_eq!(a.mode & 0o7777, 0o644);
    // An odd second: only the extended time field can hold it.
    assert_eq!(a.mtime, OLD_MTIME);
    assert_eq!(a.atime, OLD_MTIME);
    assert!(a.ctime > MTIME);
    let second = fs.getattr(&mut dev, Path::new("/dir/second.txt")).unwrap();
    assert_eq!((second.mode & 0o7777, second.mtime), (0o600, MTIME));
    let deep = fs
        .getattr(&mut dev, Path::new("/dir/sub/deep.txt"))
        .unwrap();
    assert_eq!(deep.mode & 0o7777, 0o755);
    let dir = fs.getattr(&mut dev, Path::new("/dir")).unwrap();
    assert_eq!(
        (dir.kind, dir.mode & 0o7777, dir.mtime),
        (EntryKind::Dir, 0o755, OLD_MTIME)
    );
}

// ───────────────────────────── passwords ─────────────────────────────

/// Reading with the right password works; without one, or with a wrong
/// one, every encrypted member fails cleanly.
fn check_password(name: &str, password: &str, members: &[(&str, &str)]) {
    check(name, Some(password), members);
    let encrypted: Vec<_> = members.iter().filter(|(_, n)| *n != "empty").collect();

    let (mut dev, mut fs) = open_one(name, None).unwrap();
    for (path, _) in &encrypted {
        assert!(
            read_all(&mut fs, &mut dev, path).is_err(),
            "{name}: {path} read without a password"
        );
    }
    let (mut dev, mut fs) = open_one(name, Some("not-the-password")).unwrap();
    for (path, input_name) in &encrypted {
        match read_all(&mut fs, &mut dev, path) {
            Err(_) => {}
            Ok(got) => assert!(
                got != input(input_name),
                "{name}: {path} read with a wrong password"
            ),
        }
    }
    // The listing needs no password.
    let mut found = Vec::new();
    walk(&mut fs, &mut dev, "/", &mut found);
    assert_eq!(found.len(), members.len(), "{name}");
}

const DOS_PASS: &[(&str, &str)] = &[
    ("/TEXT.TXT", "text.txt"),
    ("/X86.BIN", "x86.bin"),
    ("/RANDOM.BIN", "random.bin"),
];
const DOS_PASS_M0: &[(&str, &str)] = &[("/TEXT.TXT", "text.txt"), ("/RANDOM.BIN", "random.bin")];
const DOS_PASS_SOLID: &[(&str, &str)] = &[
    ("/TEXT.TXT", "text.txt"),
    ("/X86.BIN", "x86.bin"),
    ("/AUDIO.WAV", "audio.wav"),
];

#[test]
fn rar15_cipher() {
    check_password("r15p.rar", PW, DOS_PASS);
    check_password("r15p0.rar", PW, DOS_PASS_M0);
    check_password("r15ps.rar", PW, DOS_PASS_SOLID);
}

#[test]
fn rar20_cipher() {
    check_password("r20p.rar", PW, DOS_PASS);
    check_password("r20p0.rar", PW, DOS_PASS_M0);
    check_password("r20ps.rar", PW, DOS_PASS_SOLID);
}

#[cfg(feature = "rar-aes")]
mod aes {
    use super::*;

    const PASS_M0: &[(&str, &str)] = &[("/text.txt", "text.txt"), ("/random.bin", "random.bin")];
    const LONG_PW: &str = "a-password-of-sixty-characters-to-cross-the-sha1-block-size-x";

    #[test]
    fn rar5_passwords() {
        check_password("v5_pass.rar", PW, BASIC);
        check_password("v5_pass_m0.rar", PW, PASS_M0);
        check_password("v5_pass_solid.rar", PW, TEXT_X86_DIR);
        // The stored password check value turns a wrong password into an
        // error before any data is decoded.
        let (mut dev, mut fs) = open_one("v5_pass.rar", Some("wrong")).unwrap();
        let err = read_all(&mut fs, &mut dev, "/text.txt").unwrap_err();
        assert!(err.to_string().contains("password"), "{err}");
    }

    #[test]
    fn rar5_blake2sp() {
        check("v5_blake.rar", None, BASIC);
        // With a password the stored digests are HMAC-tweaked.
        check_password(
            "v5_blake_pass.rar",
            PW,
            &[("/text.txt", "text.txt"), ("/x86.bin", "x86.bin")],
        );
    }

    #[test]
    fn rar5_encrypted_headers() {
        check("v5_hp.rar", Some(PW), BASIC);
        let (_, fs) = open_one("v5_hp.rar", Some(PW)).unwrap();
        assert!(fs.info().encrypted_headers);
        let err = open_one("v5_hp.rar", None).err().unwrap();
        assert!(err.to_string().contains("password"), "{err}");
        let err = open_one("v5_hp.rar", Some("wrong")).err().unwrap();
        assert!(err.to_string().contains("password"), "{err}");
    }

    #[test]
    fn rar4_passwords() {
        check_password("v4_pass.rar", PW, BASIC);
        check_password("v4_pass_m0.rar", PW, PASS_M0);
        check_password("v4_pass_solid.rar", PW, TEXT_X86_DIR);
        // 61 characters, 130 bytes with the salt: the key derivation
        // hashes whole blocks straight out of the password buffer, where
        // RAR's SHA-1 has its quirk (any password of 28 or more does).
        assert!(LONG_PW.len() >= 28);
        check_password(
            "v4_pass_long.rar",
            LONG_PW,
            &[("/text.txt", "text.txt"), ("/x86.bin", "x86.bin")],
        );
    }

    #[test]
    fn rar4_encrypted_headers() {
        check("v4_hp.rar", Some(PW), BASIC);
        let (_, fs) = open_one("v4_hp.rar", Some(PW)).unwrap();
        assert!(fs.info().encrypted_headers);
        let err = open_one("v4_hp.rar", None).err().unwrap();
        assert!(err.to_string().contains("password"), "{err}");
        let err = open_one("v4_hp.rar", Some("wrong")).err().unwrap();
        assert!(err.to_string().contains("password"), "{err}");
    }

    #[test]
    fn encrypted_volume_sets() {
        for (first, members) in [
            ("v5_vol_ps.part1.rar", MIXED),
            (
                "v5_vol_hp.part1.rar",
                &[
                    ("/text.txt", "text.txt"),
                    ("/x86.bin", "x86.bin"),
                    ("/random.bin", "random.bin"),
                    ("/image.bmp", "image.bmp"),
                ][..],
            ),
            ("v4_vol_ps.part1.rar", MIXED),
            (
                "v4_vol_hp.part1.rar",
                &[
                    ("/text.txt", "text.txt"),
                    ("/x86.bin", "x86.bin"),
                    ("/random.bin", "random.bin"),
                    ("/image.bmp", "image.bmp"),
                ][..],
            ),
            (
                "v4_vol_m0p.part1.rar",
                &[
                    ("/text.txt", "text.txt"),
                    ("/random.bin", "random.bin"),
                    ("/x86.bin", "x86.bin"),
                ][..],
            ),
        ] {
            let vols = volume_set(first, true);
            let (mut dev, mut fs) =
                open_set(&vols, Some(PW)).unwrap_or_else(|e| panic!("{first}: {e}"));
            assert!(
                fs.info().multi_volume && !fs.info().missing_volumes,
                "{first}"
            );
            check_members(&mut fs, &mut dev, members);
        }
    }
}

/// Without `rar-aes` an AES-encrypted member is refused by name, not
/// misread.
#[cfg(not(feature = "rar-aes"))]
#[test]
fn aes_needs_its_feature() {
    for name in ["v5_pass.rar", "v4_pass.rar"] {
        let (mut dev, mut fs) = open_one(name, Some(PW)).unwrap();
        let err = read_all(&mut fs, &mut dev, "/text.txt").unwrap_err();
        assert!(err.to_string().contains("rar-aes"), "{name}: {err}");
    }
    for name in ["v5_hp.rar", "v4_hp.rar"] {
        let err = open_one(name, Some(PW)).err().unwrap();
        assert!(err.to_string().contains("rar-aes"), "{name}: {err}");
    }
}

// ───────────────────────────── volumes ─────────────────────────────

#[test]
fn volume_sets() {
    let stored: &[(&str, &str)] = &[
        ("/text.txt", "text.txt"),
        ("/random.bin", "random.bin"),
        ("/x86.bin", "x86.bin"),
    ];
    for (first, new_numbering, format, members) in [
        ("v5_vol.part1.rar", true, 5, MIXED),
        ("v5_vol_m0.part1.rar", true, 5, stored),
        ("v4_vol.part1.rar", true, 4, MIXED),
        ("v4_old.rar", false, 4, MIXED),
        ("r15v.rar", false, 4, DOS_MIXED),
        ("r20v.rar", false, 4, DOS_MIXED),
    ] {
        let vols = volume_set(first, new_numbering);
        let (mut dev, mut fs) = open_set(&vols, None).unwrap_or_else(|e| panic!("{first}: {e}"));
        let info = fs.info().clone();
        assert_eq!(info.format, format, "{first}");
        assert!(info.multi_volume, "{first}");
        assert!(!info.missing_volumes, "{first}");
        assert_eq!(info.new_numbering, new_numbering, "{first}");
        check_members(&mut fs, &mut dev, members);
    }
}

/// RAR 5 volumes carry their number, so any supply order works.
#[test]
fn rar5_volumes_in_any_order() {
    let vols = volume_set("v5_vol.part1.rar", true);
    assert_eq!(vols.len(), 4);
    let shuffled = vec![
        vols[2].clone(),
        vols[0].clone(),
        vols[3].clone(),
        vols[1].clone(),
    ];
    let (mut dev, mut fs) = open_set(&shuffled, None).unwrap();
    assert!(!fs.info().missing_volumes);
    check_members(&mut fs, &mut dev, MIXED);
}

/// Older volumes carry no number. Sorted file names put `.r00` before
/// `.rar`; the first volume is recognised wherever it is, and the others
/// are taken in the order given.
#[test]
fn old_volumes_with_the_first_one_last() {
    for (first, members) in [
        ("v4_old.rar", MIXED),
        ("r15v.rar", DOS_MIXED),
        ("r20v.rar", DOS_MIXED),
    ] {
        let mut vols = volume_set(first, false);
        let head = vols.remove(0);
        vols.push(head);
        let (mut dev, mut fs) = open_set(&vols, None).unwrap();
        assert!(!fs.info().missing_volumes, "{first}");
        check_members(&mut fs, &mut dev, members);
    }
}

/// With a volume missing the listing is still complete; members wholly
/// inside the supplied volumes read, the ones that span the gap fail.
#[test]
fn missing_volumes() {
    for (first, new_numbering) in [("v5_vol.part1.rar", true), ("v4_vol.part1.rar", true)] {
        let vols = volume_set(first, new_numbering);
        let (mut dev, mut fs) = open_set(&vols[..1], None).unwrap();
        assert!(fs.info().missing_volumes, "{first}");
        let mut found = Vec::new();
        walk(&mut fs, &mut dev, "/", &mut found);
        assert!(!found.is_empty(), "{first}");
        let mut ok = 0;
        let mut failed = 0;
        for path in &found {
            match read_all(&mut fs, &mut dev, path) {
                Ok(got) => {
                    assert!(
                        got == input(path.trim_start_matches('/')),
                        "{first}: {path}"
                    );
                    ok += 1;
                }
                Err(_) => failed += 1,
            }
        }
        assert!(failed >= 1, "{first}: the split member must fail");
        assert!(ok + failed == found.len());

        // The last volume alone starts in the middle of a member.
        let (mut dev, mut fs) = open_set(&vols[vols.len() - 1..], None).unwrap();
        assert!(fs.info().missing_volumes, "{first}");
        let mut found = Vec::new();
        walk(&mut fs, &mut dev, "/", &mut found);
        for path in &found {
            if let Ok(got) = read_all(&mut fs, &mut dev, path) {
                assert!(
                    got == input(path.trim_start_matches('/')),
                    "{first}: {path}"
                );
            }
        }
    }
    // Something that is not an archive is refused as a volume.
    let vols = [fixture("v5_vol.part1.rar"), vec![0u8; 4096]];
    assert!(open_set(&vols, None).is_err());
    let vols = [fixture("v5_vol.part1.rar"), fixture("v4_vol.part2.rar")];
    assert!(open_set(&vols, None).is_err());
}

// ───────────────────────────── handles ─────────────────────────────

#[test]
fn seekable_handles() {
    for (name, path, input_name) in [
        ("v5_m5.rar", "/text.txt", "text.txt"),
        ("v5_m0.rar", "/random.bin", "random.bin"),
        ("v5_solid.rar", "/image.bmp", "image.bmp"),
        ("v4_m5.rar", "/x86.bin", "x86.bin"),
        ("v4_ppmd.rar", "/dir/second.txt", "dir/second.txt"),
        ("r15m5.rar", "/TEXT.TXT", "text.txt"),
        ("r20mm.rar", "/AUDIO.WAV", "audio.wav"),
    ] {
        let exp = input(input_name);
        let (mut dev, mut fs) = open_one(name, None).unwrap();
        let mut h = fs.open_file_ro(&mut dev, Path::new(path)).unwrap();
        assert_eq!(h.len(), exp.len() as u64, "{name}");
        let mut r = Lcg(42);
        let mut buf = vec![0u8; 700];
        // Forward and backward jumps of every size.
        for _ in 0..40 {
            let at = r.below(exp.len() as u32) as usize;
            let n = (1 + r.below(buf.len() as u32 - 1) as usize).min(exp.len() - at);
            h.seek(SeekFrom::Start(at as u64)).unwrap();
            h.read_exact(&mut buf[..n]).unwrap();
            assert!(buf[..n] == exp[at..at + n], "{name}: {path} at {at}+{n}");
        }
        // Relative to the end, and past it.
        h.seek(SeekFrom::End(-10)).unwrap();
        let mut tail = Vec::new();
        h.read_to_end(&mut tail).unwrap();
        assert!(tail == exp[exp.len() - 10..], "{name}");
        assert_eq!(h.seek(SeekFrom::End(5)).unwrap(), exp.len() as u64 + 5);
        assert_eq!(h.read(&mut buf).unwrap(), 0);
        assert!(
            h.seek(SeekFrom::Current(-(exp.len() as i64) - 100))
                .is_err()
        );
        // And from the start again, in full.
        h.seek(SeekFrom::Start(0)).unwrap();
        let mut all = Vec::new();
        h.read_to_end(&mut all).unwrap();
        assert!(all == exp, "{name}");
    }
}

/// An archive behind a self-extracting stub: `probe` only looks at
/// offset 0, `open` finds the signature.
#[test]
fn archive_behind_a_stub() {
    for (name, format) in [("v4_m3.rar", 4), ("v5_m3.rar", 5), ("r20m3.rar", 4)] {
        let plain = fixture(name);
        assert!(probe(&mut dev_from(&plain)).unwrap());
        let mut sfx = vec![0u8; 4096];
        sfx[..2].copy_from_slice(b"MZ");
        // A decoy: the signature's first bytes without the rest.
        sfx[100..106].copy_from_slice(b"Rar!\x1a\x07");
        sfx[106] = 0x7F;
        sfx.extend_from_slice(&plain);
        assert!(!probe(&mut dev_from(&sfx)).unwrap());
        let (mut dev, mut fs) = open_set(&[sfx], None).unwrap();
        assert_eq!(fs.info().format, format);
        assert_eq!(fs.info().offset, 4096);
        let members = if name.starts_with('r') {
            DOS_BASIC
        } else {
            BASIC
        };
        check_members(&mut fs, &mut dev, members);
    }
}

#[test]
fn probe_rejects_foreign_data() {
    assert!(!probe(&mut dev_from(b"")).unwrap());
    assert!(!probe(&mut dev_from(b"Rar!")).unwrap());
    assert!(!probe(&mut dev_from(&[0u8; 512])).unwrap());
    assert!(!probe(&mut dev_from(b"PK\x03\x04 not a rar archive")).unwrap());
    assert!(!probe(&mut dev_from(b"Rar!\x1a\x07\x02\x00 a future format")).unwrap());
    // Opening foreign data yields an empty tree, not an error or a panic.
    let (mut dev, mut fs) = open_set(&[vec![0x55u8; 2048]], None).unwrap();
    assert!(fs.list(&mut dev, Path::new("/")).unwrap().is_empty());
}

// ───────────────────────────── damage ─────────────────────────────

/// A flipped bit in a member's data is reported when the member is read
/// to its end, for stored and compressed data and both checksum kinds;
/// the undamaged members of the same archive still read.
#[test]
fn damaged_data_is_reported() {
    /// Read every member; return the lower-cased names of those that fail.
    fn failing(name: &str, arc: Vec<u8>) -> Vec<String> {
        let (mut dev, mut fs) = open_set(&[arc], None).unwrap();
        let mut found = Vec::new();
        walk(&mut fs, &mut dev, "/", &mut found);
        assert_eq!(found.len(), 4, "{name}");
        let mut bad = Vec::new();
        for path in &found {
            let key = path.trim_start_matches('/').to_ascii_lowercase();
            match read_all(&mut fs, &mut dev, path) {
                Ok(got) => assert!(got == input(&key), "{name}: {path} read wrong data"),
                Err(_) => bad.push(key),
            }
        }
        bad
    }
    let random = input("random.bin");
    for name in [
        "v5_m0.rar",
        "v5_m3.rar",
        "v5_blake.rar",
        "v4_m0.rar",
        "v4_m3.rar",
        "r15m0.rar",
        "r15m3.rar",
        "r20m0.rar",
        "r20m3.rar",
    ] {
        let arc = fixture(name);
        // Incompressible data is stored verbatim at every method, so the
        // member's bytes can be found in the archive.
        let start = arc
            .windows(random.len())
            .position(|w| w == random)
            .unwrap_or_else(|| panic!("{name}: random.bin is not stored verbatim"));
        let mut bad = arc.clone();
        bad[start + random.len() / 2] ^= 0x10;
        assert_eq!(failing(name, bad), ["random.bin"], "{name}: stored data");

        // The member before it is x86.bin; its packed data ends where the
        // header of random.bin (well under 150 bytes) begins.
        let mut bad = arc.clone();
        bad[start - 150] ^= 0x10;
        assert_eq!(failing(name, bad), ["x86.bin"], "{name}: packed data");
    }
}

// ───────────────────────────── robustness ─────────────────────────────

/// Open (possibly damaged) archive bytes and touch everything: listing,
/// attributes, links, the head of every file. Must return, never panic.
fn exercise(bytes: Vec<u8>, password: Option<&str>) {
    let Ok((mut dev, mut fs)) = open_set(&[bytes], password) else {
        return;
    };
    let mut stack = vec!["/".to_owned()];
    let mut budget = 2000u32;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs.list(&mut dev, Path::new(&dir)) else {
            continue;
        };
        for e in entries {
            if budget == 0 {
                return;
            }
            budget -= 1;
            let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            let _ = fs.getattr(&mut dev, Path::new(&path));
            match e.kind {
                EntryKind::Dir => stack.push(path),
                EntryKind::Symlink => {
                    let _ = fs.read_symlink(&mut dev, Path::new(&path));
                }
                _ => {
                    if let Ok(r) = fs.read_file(&mut dev, Path::new(&path)) {
                        // Bounded: a damaged size field can claim any
                        // length, and decoding runs as long as data lasts.
                        let mut sink = Vec::new();
                        let _ = r.take(1 << 20).read_to_end(&mut sink);
                    }
                    if let Ok(mut h) = fs.open_file_ro(&mut dev, Path::new(&path)) {
                        let mut buf = [0u8; 64];
                        let _ = h.seek(SeekFrom::Start((h.len() / 2).min(1 << 20)));
                        let _ = h.read(&mut buf);
                    }
                }
            }
        }
    }
}

/// `exercise`, failing if one damaged archive keeps the reader busy for
/// long: every case here is a few KiB and must be dealt with at once.
fn exercise_timed(what: &str, bytes: Vec<u8>) {
    let t = std::time::Instant::now();
    exercise(bytes, Some(PW));
    let took = t.elapsed();
    assert!(took.as_secs() < 20, "{what}: took {took:?}");
}

/// One representative per container generation, coder and feature.
const SAMPLES: &[&str] = &[
    "v5_m3.rar",
    "v5_solid.rar",
    "v5_e8.rar",
    "v5_links.rar",
    "v5_vol.part2.rar",
    "v4_m3.rar",
    "v4_filters.rar",
    "v4_ppmd.rar",
    "v4_links.rar",
    "v4_old.r00",
    "r15m5.rar",
    "r20mm.rar",
    "r20p.rar",
];
/// Costlier ones (large members, long solid chains), used for truncation
/// only.
const MORE_SAMPLES: &[&str] = &[
    "v5_arm.rar",
    "v5_filters.rar",
    "v4_solid.rar",
    "v4_ppmd_solid.rar",
    "v4_itanium.rar",
    "r15sol.rar",
    "r15ps.rar",
    "r20mms.rar",
    "r20ps.rar",
];
#[cfg(feature = "rar-aes")]
const AES_SAMPLES: &[&str] = &["v5_pass.rar", "v5_hp.rar", "v4_pass.rar", "v4_hp.rar"];

#[test]
fn truncated_archives_never_panic() {
    for name in SAMPLES.iter().chain(MORE_SAMPLES) {
        let arc = fixture(name);
        let mut cuts: Vec<usize> = (0..48.min(arc.len())).collect();
        cuts.extend((1..24).map(|i| arc.len() * i / 24));
        cuts.extend([arc.len() - 1, arc.len() - 7, arc.len() - 16]);
        for cut in cuts {
            exercise_timed(&format!("{name} cut at {cut}"), arc[..cut].to_vec());
        }
    }
    #[cfg(feature = "rar-aes")]
    for name in AES_SAMPLES {
        let arc = fixture(name);
        for i in 0..12 {
            let cut = arc.len() * i / 12;
            exercise_timed(&format!("{name} cut at {cut}"), arc[..cut].to_vec());
        }
    }
}

#[test]
fn corrupted_archives_never_panic() {
    for name in SAMPLES {
        let arc = fixture(name);
        let mut r = Lcg(0xC0FFEE);
        // Every byte of the leading headers, with a bit flipped and
        // saturated…
        for at in 0..arc.len().min(96) {
            for v in [arc[at] ^ 0x01, 0xFF] {
                let mut bad = arc.clone();
                bad[at] = v;
                exercise_timed(&format!("{name} byte {at} = {v:#x}"), bad);
            }
        }
        // …and random damage across the whole file (later headers,
        // Huffman tables, filter declarations, PPMd data).
        for i in 0..80 {
            let mut bad = arc.clone();
            for _ in 0..1 + r.below(3) {
                let at = r.below(arc.len() as u32) as usize;
                bad[at] = r.next() as u8;
            }
            exercise_timed(&format!("{name} random case {i}"), bad);
        }
    }
    #[cfg(feature = "rar-aes")]
    for name in AES_SAMPLES {
        let arc = fixture(name);
        let mut r = Lcg(7);
        for i in 0..24 {
            let mut bad = arc.clone();
            let at = r.below(arc.len() as u32) as usize;
            bad[at] ^= 1 << r.below(8);
            exercise_timed(&format!("{name} random case {i}"), bad);
        }
    }
}

/// `inspect` hands its member password to the RAR reader, so an archive
/// with encrypted headers opens through the generic entry point.
#[cfg(feature = "rar-aes")]
#[test]
fn encrypted_headers_open_through_inspect() {
    use fstool::inspect::AnyFs;
    let bytes = include_bytes!("rar_v4_hp.rar").to_vec();
    let mut dev = MemoryBackend::from_bytes(bytes.clone());
    assert!(AnyFs::open(&mut dev).is_err());
    let mut dev = MemoryBackend::from_bytes(bytes);
    let mut any = AnyFs::open_with_password(&mut dev, Some(PW)).unwrap();
    assert_eq!(any.kind_string(), "rar");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
}
