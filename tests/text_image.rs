//! Intel HEX / Motorola S-record / TI-TXT decoding (`fstool::block::text_image`).
//!
//! Fixtures `tests/text_image_*` are written by `tests/text_image_mkfixtures.sh`
//! with srec_cat 1.65.0 (SRecord) and GNU objcopy (GNU Binutils) 2.45 from
//! three pseudo-random payloads `a.bin` (700 bytes), `b.bin` (300) and
//! `c.bin` (513):
//!
//! ```sh
//! A="a.bin -binary -offset"; B="b.bin -binary -offset"; C="c.bin -binary -offset"
//! srec_cat $A 0x100 $B 0x2000 -o i8.hex -Intel -address-length=2
//! srec_cat $A 0xFE00 $B 0x9F000 -execution-start-address=0x9F010 \
//!     -o i16.hex -Intel -address-length=3
//! srec_cat $A 0x100 $B 0x12340 $C 0x08100000 -execution-start-address=0x08100001 \
//!     -o i32.hex -Intel -address-length=4 -line-termination=crlf
//! srec_cat $A 0x100 $B 0x2000 -header=fstool-s19 -execution-start-address=0x2000 \
//!     -o s19.srec -Motorola -address-length=2
//! srec_cat $A 0xFE00 $B 0x9F000 -header=fstool-s28 -execution-start-address=0x9F010 \
//!     -o s28.srec -Motorola -address-length=3
//! srec_cat $A 0x100 $B 0x12340 $C 0x08100000 -header=fstool-s37 \
//!     -execution-start-address=0x08100001 -o s37.srec -Motorola -address-length=4 \
//!     -line-termination=crlf
//! srec_cat $A 0x100 $B 0x12340 $C 0x08100000 -o ti.txt -Texas_Instruments_TeXT
//! objcopy -I binary -O ihex --change-addresses 0x9F000 --set-start 0x9F010 a.bin objcopy_seg.hex
//! objcopy -I ihex -O ihex i32.hex objcopy_lin.hex
//! objcopy -I binary -O srec --change-addresses 0x100 --set-start 0x104 a.bin objcopy_s19.srec
//! objcopy -I ihex -O srec i32.hex objcopy_s37.srec
//! ```
//!
//! Hand-built (no tool emits them on request): type 02 offset wrap-around,
//! type 04 wrap at 4 GiB, S6 count records, overlapping records, the
//! hostile sparse files and the malformed inputs.
#![cfg(feature = "text-image")]

use fstool::Error;
use fstool::block::text_image::{self, Format, Options, Segment, TextImage, Variant};
use fstool::block::{BlockDevice, MemoryBackend};
use std::io::{Read, Seek, SeekFrom, Write};

const A: &[u8] = include_bytes!("text_image_a.bin");
const B: &[u8] = include_bytes!("text_image_b.bin");
const C: &[u8] = include_bytes!("text_image_c.bin");

const I8: &[u8] = include_bytes!("text_image_i8.hex");
const I16: &[u8] = include_bytes!("text_image_i16.hex");
const I32: &[u8] = include_bytes!("text_image_i32.hex");
const S19: &[u8] = include_bytes!("text_image_s19.srec");
const S28: &[u8] = include_bytes!("text_image_s28.srec");
const S37: &[u8] = include_bytes!("text_image_s37.srec");
const TI: &[u8] = include_bytes!("text_image_ti.txt");
const OBJ_SEG: &[u8] = include_bytes!("text_image_objcopy_seg.hex");
const OBJ_LIN: &[u8] = include_bytes!("text_image_objcopy_lin.hex");
const OBJ_S19: &[u8] = include_bytes!("text_image_objcopy_s19.srec");
const OBJ_S37: &[u8] = include_bytes!("text_image_objcopy_s37.srec");

const ALL: &[(&[u8], Format)] = &[
    (I8, Format::IntelHex),
    (I16, Format::IntelHex),
    (I32, Format::IntelHex),
    (OBJ_SEG, Format::IntelHex),
    (OBJ_LIN, Format::IntelHex),
    (S19, Format::SRecord),
    (S28, Format::SRecord),
    (S37, Format::SRecord),
    (OBJ_S19, Format::SRecord),
    (OBJ_S37, Format::SRecord),
    (TI, Format::TiTxt),
];

type Layout<'a> = &'a [(u64, &'a [u8])];
const SMALL: Layout = &[(0x100, A), (0x2000, B)];
const MID: Layout = &[(0xFE00, A), (0x9F000, B)];
const BIG: Layout = &[(0x100, A), (0x12340, B), (0x0810_0000, C)];

fn dev(text: &[u8]) -> Box<dyn BlockDevice> {
    Box::new(MemoryBackend::from_bytes(text.to_vec()))
}

fn open(text: &[u8]) -> TextImage {
    text_image::open(dev(text)).expect("open")
}

fn parse(text: &str) -> fstool::Result<TextImage> {
    TextImage::from_text(text.as_bytes(), &Options::default())
}

fn read(img: &mut TextImage, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    img.read_at(offset, &mut buf).expect("read_at");
    buf
}

/// The image holds exactly `layout`, with 0xFF everywhere else.
fn check(img: &mut TextImage, layout: Layout) {
    let base = layout[0].0;
    let (last, last_data) = layout[layout.len() - 1];
    assert_eq!(img.base_address(), base);
    assert_eq!(img.total_size(), last + last_data.len() as u64 - base);
    let segments: Vec<Segment> = layout
        .iter()
        .map(|&(address, d)| Segment {
            address,
            len: d.len() as u64,
        })
        .collect();
    assert_eq!(img.loaded_segments(), segments);
    assert_eq!(
        img.loaded_len(),
        layout.iter().map(|(_, d)| d.len() as u64).sum::<u64>()
    );
    for (i, &(addr, data)) in layout.iter().enumerate() {
        assert_eq!(
            read(img, addr - base, data.len()),
            data,
            "piece at {addr:#x}"
        );
        // Odd offsets and lengths inside the piece.
        for (from, len) in [(1, 1), (17, 250), (data.len() - 3, 3)] {
            assert_eq!(
                read(img, addr - base + from as u64, len),
                &data[from..from + len]
            );
        }
        if let Some(&(next, _)) = layout.get(i + 1) {
            // The gap, and a read straddling both of its edges.
            let end = addr + data.len() as u64;
            let gap = (next - end).min(4096) as usize;
            assert!(read(img, end - base, gap).iter().all(|&b| b == 0xFF));
            assert!(
                read(img, next - base - gap as u64, gap)
                    .iter()
                    .all(|&b| b == 0xFF)
            );
            let mut want = data[data.len() - 5..].to_vec();
            want.extend_from_slice(&[0xFF; 7]);
            assert_eq!(read(img, end - base - 5, 12), want);
            let mut want = vec![0xFF; 3];
            want.extend_from_slice(&layout[i + 1].1[..9]);
            assert_eq!(read(img, next - base - 3, 12), want);
        }
    }
    // Whole device in one read when it is small.
    if img.total_size() < 1 << 20 {
        let mut want = vec![0xFF; img.total_size() as usize];
        for &(addr, data) in layout {
            let at = (addr - base) as usize;
            want[at..at + data.len()].copy_from_slice(data);
        }
        assert_eq!(read(img, 0, want.len()), want);
        let mut streamed = Vec::new();
        img.seek(SeekFrom::Start(0)).unwrap();
        img.read_to_end(&mut streamed).unwrap();
        assert_eq!(streamed, want);
    }
    let size = img.total_size();
    assert!(matches!(
        img.read_at(size, &mut [0u8; 1]),
        Err(Error::OutOfBounds { .. })
    ));
    assert!(matches!(
        img.read_at(u64::MAX, &mut [0u8; 2]),
        Err(Error::OutOfBounds { .. })
    ));
    img.read_at(size, &mut []).unwrap();
}

// ---- record builders for hand-made inputs ----

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn ihex(kind: u8, offset: u16, data: &[u8]) -> String {
    let mut rec = vec![data.len() as u8, (offset >> 8) as u8, offset as u8, kind];
    rec.extend_from_slice(data);
    let sum = rec.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rec.push(sum.wrapping_neg());
    format!(":{}\n", hex(&rec))
}

const IHEX_EOF: &str = ":00000001FF\n";

fn srec(kind: u8, address: u32, data: &[u8]) -> String {
    let width = match kind {
        0 | 1 | 5 | 9 => 2,
        2 | 6 | 8 => 3,
        _ => 4,
    };
    let mut rec = vec![(width + data.len() + 1) as u8];
    rec.extend_from_slice(&address.to_be_bytes()[4 - width..]);
    rec.extend_from_slice(data);
    let sum = rec.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rec.push(!sum);
    format!("S{kind}{}\n", hex(&rec))
}

// ---- reference fixtures ----

#[test]
fn srec_cat_intel_i8hex() {
    let mut img = open(I8);
    assert_eq!(img.variant(), Variant::I8Hex);
    assert_eq!(img.variant().format(), Format::IntelHex);
    assert_eq!(img.entry_address(), None);
    assert_eq!(img.start_segment(), None);
    assert_eq!(img.header(), None);
    assert!(img.is_terminated());
    assert_eq!(img.block_size(), 512);
    check(&mut img, SMALL);
}

#[test]
fn srec_cat_intel_i16hex_crosses_64k() {
    let mut img = open(I16);
    assert_eq!(img.variant(), Variant::I16Hex);
    // srec_cat stores the linear start address 0x0009F010 across the
    // CS and IP fields of the type 03 record.
    assert_eq!(img.start_segment(), Some((0x0009, 0xF010)));
    assert_eq!(img.entry_address(), Some(0x90 + 0xF010));
    check(&mut img, MID);
}

#[test]
fn srec_cat_intel_i32hex_crlf_above_1mib() {
    assert!(I32.windows(2).any(|w| w == b"\r\n"));
    let mut img = open(I32);
    assert_eq!(img.variant(), Variant::I32Hex);
    assert_eq!(img.entry_address(), Some(0x0810_0001));
    assert_eq!(img.start_segment(), None);
    check(&mut img, BIG);
}

#[test]
fn srec_cat_motorola_s19_s28_s37() {
    for (text, variant, layout, header, entry) in [
        (S19, Variant::S19, SMALL, "fstool-s19", 0x2000),
        (S28, Variant::S28, MID, "fstool-s28", 0x9F010),
        (S37, Variant::S37, BIG, "fstool-s37", 0x0810_0001),
    ] {
        let mut img = open(text);
        assert_eq!(img.variant(), variant);
        assert_eq!(img.variant().format(), Format::SRecord);
        assert_eq!(img.header(), Some(header.as_bytes()));
        assert_eq!(img.header_text().as_deref(), Some(header));
        assert_eq!(img.entry_address(), Some(entry));
        assert!(img.is_terminated());
        check(&mut img, layout);
    }
}

#[test]
fn srec_cat_ti_txt() {
    let mut img = open(TI);
    assert_eq!(img.variant(), Variant::TiTxt);
    assert_eq!(img.variant().format(), Format::TiTxt);
    assert_eq!(img.entry_address(), None);
    assert!(img.is_terminated());
    check(&mut img, BIG);
}

#[test]
fn objcopy_ihex() {
    // Below 1 MiB objcopy addresses data through type 02 records; the
    // start address (moved along by --change-addresses) is a type 05.
    let mut img = open(OBJ_SEG);
    assert_eq!(img.variant(), Variant::I32Hex);
    assert_eq!(img.entry_address(), Some(0x9F010 + 0x9F000));
    check(&mut img, &[(0x9F000, A)]);

    // Type 02 and type 04 records mixed in one file.
    let mut img = open(OBJ_LIN);
    assert_eq!(img.variant(), Variant::I32Hex);
    assert_eq!(img.entry_address(), Some(0x0810_0001));
    check(&mut img, BIG);
}

#[test]
fn objcopy_srec() {
    let mut img = open(OBJ_S19);
    assert_eq!(img.variant(), Variant::S19);
    assert_eq!(img.header_text().as_deref(), Some("objcopy_s19.srec"));
    assert_eq!(img.entry_address(), Some(0x204));
    check(&mut img, &[(0x100, A)]);

    let mut img = open(OBJ_S37);
    assert_eq!(img.variant(), Variant::S37);
    assert_eq!(img.entry_address(), Some(0x0810_0001));
    check(&mut img, BIG);
}

// ---- probe ----

#[test]
fn probe_detects_each_format() {
    for &(text, format) in ALL {
        let mut d = MemoryBackend::from_bytes(text.to_vec());
        assert!(text_image::probe(&mut d).unwrap());
        assert_eq!(text_image::probe_format(&mut d).unwrap(), Some(format));
        // Leading blank lines and indentation.
        let mut padded = b"\r\n \t".to_vec();
        padded.extend_from_slice(text);
        let mut d = MemoryBackend::from_bytes(padded);
        assert_eq!(text_image::probe_format(&mut d).unwrap(), Some(format));
    }
}

#[test]
fn probe_rejects_foreign_data() {
    let mut zeros_then_hex = vec![0u8; 64];
    zeros_then_hex.extend_from_slice(I8);
    let mut binary_tail = I8[..200].to_vec();
    binary_tail.extend_from_slice(&[0x00, 0x01, 0xFE, 0x0A]);
    let long_line = [b':'; 5000];
    let foreign: &[&[u8]] = &[
        b"",
        b"\n\n",
        b":",
        b"S",
        b"@",
        A,
        B,
        C,
        &[0u8; 4096],
        &[0xFF; 600],
        b"Some plain text.\nSecond line.\n",
        b"S1 is not a record\n",
        b"SQUASHFS and so on\n",
        b":10010000C67E816B4BFBE2FB54F6BDDF7C1CE187B7\n", // bad checksum
        b":0000000600\n",                                 // unknown record type
        b"S1130100C67E816B4BFBE2FB54F6BDDF7C1CE187B3\n",  // bad checksum
        b"S4030000FC\n",
        b"@0100\n",
        b"@0100\nq\n",
        b"@beef cafe\n00 11\n",
        b"@0100\nhello world\n",
        b"@author\nAB CD\n",
        &zeros_then_hex,
        &binary_tail,
        &long_line,
    ];
    for (i, data) in foreign.iter().enumerate() {
        let mut d = MemoryBackend::from_bytes(data.to_vec());
        assert!(!text_image::probe(&mut d).unwrap(), "foreign input {i}");
    }
}

// ---- checksums and record framing ----

#[test]
fn corrupted_checksums_are_rejected() {
    for &(text, _) in ALL {
        // Change one hex digit (not the record type) a third of the way in, and
        // then the last digit (the checksum) of the first record.
        let mut at = text.len() / 3;
        while !text[at - 1..at + 2].iter().all(u8::is_ascii_hexdigit) {
            at += 1;
        }
        let first_end = text.iter().position(|&b| b == b'\r' || b == b'\n').unwrap() - 1;
        for pos in [at, first_end] {
            let mut bad = text.to_vec();
            bad[pos] = if bad[pos] == b'0' { b'1' } else { b'0' };
            let result = text_image::open(dev(&bad));
            if text == TI {
                // TI-TXT carries no checksum: the byte just differs.
                let mut img = result.unwrap();
                let mut good = open(text);
                let n = img.total_size().min(0x3000) as usize;
                assert!(pos != at || read(&mut img, 0, n) != read(&mut good, 0, n));
            } else {
                let err = result.unwrap_err();
                assert!(matches!(err, Error::InvalidImage(_)), "{err}");
                if pos == first_end {
                    let mut d = MemoryBackend::from_bytes(bad);
                    assert!(!text_image::probe(&mut d).unwrap());
                }
            }
        }
    }
}

#[test]
fn malformed_records_are_rejected() {
    let bad = [
        ":0100000041\n",            // count says 1, no data
        ":00000001FF00\n",          // longer than its count
        ":0000000\n",               // odd number of digits
        ":00000G01FF\n",            // not hex
        ":000001FF\n",              // too short
        ":0100000100FE\n",          // end of file with data
        ":01000002AA53\n",          // type 02 with one byte
        ":0200000512340000B5\n",    // type 05 with two bytes (bad sum too)
        ":00000006FA\n",            // unknown type
        "10010000C67E816B\n",       // no start code
        "S10300FFFD\nS4030000FC\n", // reserved S4
        "S1020000FD\n",             // count below address + checksum
        "S30400000000FB\n",         // S3 too short for its address
        "S1030000FC00\n",           // longer than its count
        "S903000000FC\n",           // wrong count
        "s1040000AA51\n",           // lower-case type letter
        "S104000 AA51\n",           // blank inside
        "00 11 22\n",               // unknown first record
        "@0100\n0 11\n",            // one-digit byte
        "@0100\n001122\n",          // unseparated bytes
        "@\n00\n",                  // empty address
        "@123456789\n00\n",         // address too wide
        "@01G0\n00\n",              // not hex
        "@0100\nq\n",               // no data at all
        ":00000001FF\n",            // no data at all
        "S9030000FC\n",             // no data at all
        "",
        " \r\n\t\n",
    ];
    for text in bad {
        let err = parse(text).expect_err(text);
        assert!(matches!(err, Error::InvalidImage(_)), "{text:?}: {err}");
    }
    // Forced formats report the same errors instead of guessing.
    for format in [Format::IntelHex, Format::SRecord, Format::TiTxt] {
        for &(text, real) in ALL {
            let options = Options {
                format: Some(format),
                ..Options::default()
            };
            assert_eq!(TextImage::from_text(text, &options).is_ok(), format == real);
        }
    }
    // S5/S7 records with data, 05 after wrong length.
    assert!(parse(&(srec(1, 0, b"x") + &srec(5, 1, b"y"))).is_err());
    assert!(parse(&(srec(1, 0, b"x") + &srec(9, 0, b"y"))).is_err());
    assert!(parse(&(ihex(0, 0, b"x") + &ihex(4, 0, b"abc"))).is_err());
    assert!(parse(&(ihex(0, 0, b"x") + &ihex(3, 0, b"ab"))).is_err());
    assert!(parse(&srec(1, 0, b"x").replace('S', "@")).is_err());
    // TI-TXT data before any address.
    assert!(
        TextImage::from_text(
            b"00 11\n@0100\n22\nq\n",
            &Options {
                format: Some(Format::TiTxt),
                ..Options::default()
            }
        )
        .is_err()
    );
}

// ---- Intel HEX specifics ----

#[test]
fn intel_type02_offset_wraps_inside_the_segment() {
    // Segment base 0x12340; eight bytes from offset 0xFFFC: four land at
    // the top of the segment, four wrap to its start.
    let text = ihex(2, 0, &[0x12, 0x34]) + &ihex(0, 0xFFFC, b"ABCDEFGH") + IHEX_EOF;
    let mut img = parse(&text).unwrap();
    assert_eq!(img.variant(), Variant::I16Hex);
    assert_eq!(
        img.loaded_segments(),
        [
            Segment {
                address: 0x12340,
                len: 4
            },
            Segment {
                address: 0x12340 + 0xFFFC,
                len: 4
            }
        ]
    );
    assert_eq!(img.base_address(), 0x12340);
    assert_eq!(img.total_size(), 0x10000);
    assert_eq!(read(&mut img, 0, 5), b"EFGH\xFF");
    assert_eq!(read(&mut img, 0xFFFB, 5), b"\xFFABCD");

    // Highest segmented address: FFFF:FFFF = 0x10FFEF.
    let text = ihex(2, 0, &[0xFF, 0xFF]) + &ihex(0, 0xFFFF, b"Z") + &ihex(0, 0, b"A") + IHEX_EOF;
    let mut img = parse(&text).unwrap();
    assert_eq!(img.base_address(), 0xFFFF0);
    assert_eq!(img.total_size(), 0x10000);
    assert_eq!(read(&mut img, 0xFFFF, 1), b"Z");

    // Without a segment record a data record just runs past 64 KiB.
    let mut img = parse(&(ihex(0, 0xFFFE, b"abcd") + IHEX_EOF)).unwrap();
    assert_eq!(img.variant(), Variant::I8Hex);
    assert_eq!(img.base_address(), 0xFFFE);
    assert_eq!(read(&mut img, 0, 4), b"abcd");
}

#[test]
fn intel_type04_wraps_at_4gib() {
    let text = ihex(4, 0, &[0xFF, 0xFF]) + &ihex(0, 0xFFFE, b"wxyz") + IHEX_EOF;
    let mut img = parse(&text).unwrap();
    assert_eq!(img.variant(), Variant::I32Hex);
    assert_eq!(img.base_address(), 0);
    assert_eq!(img.total_size(), 1 << 32);
    assert_eq!(read(&mut img, 0, 3), b"yz\xFF");
    assert_eq!(read(&mut img, 0xFFFF_FFFD, 3), b"\xFFwx");
}

#[test]
fn intel_start_records_and_layout_tolerance() {
    // CS:IP = 1234:5678, CRLF, CR-only, indentation, blank lines, lower
    // case digits, a DOS Ctrl-Z and junk after the end-of-file record.
    let body = ihex(0, 0x10, b"hello") + &ihex(3, 0, &[0x12, 0x34, 0x56, 0x78]);
    let text = format!(
        "\r\n  \t{}\n{IHEX_EOF}\x1a this is ignored\n:zz\n",
        body.to_lowercase().replace('\n', "\r\n\r\n   ")
    );
    let mut img = parse(&text).unwrap();
    assert_eq!(img.variant(), Variant::I16Hex);
    assert_eq!(img.start_segment(), Some((0x1234, 0x5678)));
    assert_eq!(img.entry_address(), Some(0x12340 + 0x5678));
    assert_eq!(read(&mut img, 0, 5), b"hello");
    assert!(img.is_terminated());

    let cr_only = (ihex(0, 0, b"ab") + &ihex(0, 2, b"cd") + IHEX_EOF).replace('\n', "\r");
    let mut img = parse(&cr_only).unwrap();
    assert_eq!(read(&mut img, 0, 4), b"abcd");

    // No end-of-file record: loaded, but reported.
    let mut img = parse(&ihex(0, 0, b"ab")).unwrap();
    assert!(!img.is_terminated());
    assert_eq!(read(&mut img, 0, 2), b"ab");

    // A 255-byte record, the longest there is.
    let long: Vec<u8> = (0..255).collect();
    let mut img = parse(&(ihex(0, 0x4000, &long) + IHEX_EOF)).unwrap();
    assert_eq!(read(&mut img, 0, 255), long);
}

// ---- S-record specifics ----

#[test]
fn srec_counts_are_verified() {
    let data = srec(0, 0, b"hdr\0\0") + &srec(1, 0x10, b"abc") + &srec(1, 0x13, b"def");
    let mut img = parse(&(data.clone() + &srec(5, 2, b"") + &srec(9, 0x10, b""))).unwrap();
    assert_eq!(img.header(), Some(&b"hdr\0\0"[..]));
    assert_eq!(img.header_text().as_deref(), Some("hdr"));
    assert_eq!(read(&mut img, 0, 6), b"abcdef");
    assert_eq!(img.entry_address(), Some(0x10));
    // 24-bit count record.
    parse(&(data.clone() + &srec(6, 2, b"") + &srec(9, 0, b""))).unwrap();
    for wrong in [0, 1, 3, 0x102] {
        assert!(parse(&(data.clone() + &srec(5, wrong, b""))).is_err());
        assert!(parse(&(data.clone() + &srec(6, wrong, b""))).is_err());
    }
    // No terminator.
    let img = parse(&data).unwrap();
    assert!(!img.is_terminated());
    assert_eq!(img.entry_address(), None);
}

#[test]
fn srec_mixed_widths_and_concatenated_modules() {
    let text = srec(0, 0, b"one")
        + &srec(1, 0x1000, b"aa")
        + &srec(5, 1, b"")
        + &srec(9, 0x1000, b"")
        + &srec(0, 0, b"two")
        + &srec(2, 0x01_2000, b"bb")
        + &srec(3, 0x0100_0000, b"cc")
        + &srec(5, 2, b"")
        + &srec(7, 0x0100_0000, b"");
    let mut img = parse(&text).unwrap();
    assert_eq!(img.variant(), Variant::S37);
    assert_eq!(img.header_text().as_deref(), Some("one"));
    assert_eq!(img.entry_address(), Some(0x1000));
    assert_eq!(img.loaded_segments().len(), 3);
    assert_eq!(read(&mut img, 0x11000, 2), b"bb");
    assert_eq!(read(&mut img, 0x00FF_F000, 2), b"cc");
    assert_eq!(parse(&srec(2, 0, b"x")).unwrap().variant(), Variant::S28);
    // The longest record: count 0xFF.
    let long: Vec<u8> = (0..252).collect();
    let mut img = parse(&srec(1, 0xFFF0, &long)).unwrap();
    assert_eq!(img.total_size(), 252);
    assert_eq!(read(&mut img, 0, 252), long);
}

// ---- TI-TXT specifics ----

#[test]
fn ti_txt_handmade() {
    let text = "@f000\r\n01 02 03\t04   \r\n05\r\n@FFFE\r\n00 f0\r\nQ\r\ngarbage after q\r\n";
    let mut img = parse(text).unwrap();
    assert_eq!(img.variant(), Variant::TiTxt);
    assert_eq!(img.base_address(), 0xF000);
    assert_eq!(img.total_size(), 0x1000);
    assert_eq!(read(&mut img, 0, 6), [1, 2, 3, 4, 5, 0xFF]);
    assert_eq!(read(&mut img, 0xFFE, 2), [0x00, 0xF0]);
    assert!(img.is_terminated());
    // No terminator; 32-bit section address.
    let mut img = parse("@FFFFFFF0\nAA BB\n").unwrap();
    assert!(!img.is_terminated());
    assert_eq!(img.base_address(), 0xFFFF_FFF0);
    assert_eq!(read(&mut img, 0, 2), [0xAA, 0xBB]);
}

// ---- address map ----

#[test]
fn overlapping_records_last_wins() {
    let text = srec(1, 0x100, b"aaaaaaaaaaaaaaaa")   // 0x100..0x110
        + &srec(1, 0x120, b"bbbbbbbb")               // 0x120..0x128
        + &srec(1, 0x104, b"CC")                     // inside the first
        + &srec(1, 0x10E, b"DDDD")                   // over its end
        + &srec(1, 0x0FE, b"EEE")                    // over its start
        + &srec(1, 0x11F, b"FFFFFFFFFFF")            // swallows the second
        + &srec(1, 0x124, b"gg")                     // inside that
        + &srec(1, 0x104, b"H"); // same start as an earlier piece
    let mut img = parse(&text).unwrap();
    assert_eq!(img.base_address(), 0xFE);
    assert_eq!(
        img.loaded_segments(),
        [
            Segment {
                address: 0xFE,
                len: 0x14
            },
            Segment {
                address: 0x11F,
                len: 11
            }
        ]
    );
    assert_eq!(img.loaded_len(), 0x14 + 11);
    let size = img.total_size() as usize;
    let got = read(&mut img, 0, size);
    assert_eq!(
        got,
        b"EEEaaaHCaaaaaaaaDDDD\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFFFFFFFggFFFF"
    );
}

#[test]
fn random_overlaps_match_a_flat_model() {
    let mut seed = 0x1234_5678u32;
    let mut next = |n: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (seed >> 8) % n
    };
    for round in 0..40 {
        let mut model = vec![None; 0x900];
        let mut text = String::new();
        for _ in 0..(20 + round * 5) {
            let addr = next(0x800);
            let data: Vec<u8> = (0..1 + next(if round % 2 == 0 { 12 } else { 200 }))
                .map(|_| next(256) as u8)
                .collect();
            for (i, &b) in data.iter().enumerate() {
                model[addr as usize + i] = Some(b);
            }
            text += &match round % 3 {
                0 => srec(1, addr, &data),
                1 => ihex(0, addr as u16, &data),
                _ => format!(
                    "@{addr:X}\n{}\n",
                    hex(&data)
                        .as_bytes()
                        .chunks(2)
                        .map(|c| std::str::from_utf8(c).unwrap())
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
            };
        }
        let mut img = parse(&text).unwrap();
        let lo = model.iter().position(Option::is_some).unwrap();
        let hi = model.iter().rposition(Option::is_some).unwrap() + 1;
        assert_eq!(img.base_address(), lo as u64);
        assert_eq!(img.total_size(), (hi - lo) as u64);
        let want: Vec<u8> = model[lo..hi].iter().map(|b| b.unwrap_or(0xFF)).collect();
        assert_eq!(read(&mut img, 0, hi - lo), want, "round {round}");
        assert_eq!(
            img.loaded_len(),
            model.iter().filter(|b| b.is_some()).count() as u64
        );
        // Segments are maximal runs.
        let runs = model[lo..hi]
            .windows(2)
            .filter(|w| w[0].is_none() && w[1].is_some())
            .count()
            + 1;
        assert_eq!(img.loaded_segments().len(), runs);
        // Short reads at every offset.
        for at in (0..hi - lo).step_by(7) {
            let n = (hi - lo - at).min(1 + at % 40);
            assert_eq!(read(&mut img, at as u64, n), &want[at..at + n]);
        }
    }
}

#[test]
fn hostile_sparse_images_do_not_allocate_the_gap() {
    // Two bytes 4 GiB apart: the device is 4 GiB, the image a few bytes.
    let texts = [
        ihex(0, 0, b"A") + &ihex(4, 0, &[0xFF, 0xFF]) + &ihex(0, 0xFFFF, b"Z") + IHEX_EOF,
        srec(3, 0, b"A") + &srec(3, 0xFFFF_FFFF, b"Z") + &srec(7, 0, b""),
        "@0\n41\n@FFFFFFFF\n5A\nq\n".to_string(),
    ];
    for text in &texts {
        let mut img = text_image::open(dev(text.as_bytes())).unwrap();
        assert_eq!(img.base_address(), 0);
        assert_eq!(img.total_size(), 1 << 32);
        assert_eq!(img.loaded_len(), 2);
        assert_eq!(
            img.loaded_segments(),
            [
                Segment { address: 0, len: 1 },
                Segment {
                    address: 0xFFFF_FFFF,
                    len: 1
                }
            ]
        );
        assert_eq!(read(&mut img, 0, 4), b"A\xFF\xFF\xFF");
        assert_eq!(read(&mut img, 0xFFFF_FFFC, 4), b"\xFF\xFF\xFFZ");
        let mid = read(&mut img, 0x8000_0000 - 4096, 8192);
        assert!(mid.iter().all(|&b| b == 0xFF));
        // Sequential access through the gap.
        img.seek(SeekFrom::End(-2)).unwrap();
        let mut tail = Vec::new();
        img.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, b"\xFFZ");
    }

    // One byte more than 4 GiB is refused by default...
    let over = srec(3, 0, b"A") + &srec(3, 0xFFFF_FFFF, b"YZ");
    assert!(matches!(parse(&over), Err(Error::InvalidImage(_))));
    let over = "@0\n41\n@FFFFFFFF\n59 5A\nq\n";
    assert!(matches!(parse(over), Err(Error::InvalidImage(_))));
    // ...and a lower limit applies to the span, not to the addresses.
    let options = Options {
        max_span: 0x1000,
        ..Options::default()
    };
    assert!(TextImage::from_text(texts[1].as_bytes(), &options).is_err());
    let high = srec(3, 0xFFFF_F000, &[1; 16]) + &srec(3, 0xFFFF_FFF0, &[2; 16]);
    let img = TextImage::from_text(high.as_bytes(), &options).unwrap();
    assert_eq!(img.total_size(), 0x1000);
    let options = Options {
        max_span: 0xFFF,
        ..Options::default()
    };
    assert!(TextImage::from_text(high.as_bytes(), &options).is_err());
}

// ---- options and the device interface ----

#[test]
fn options_base_fill_and_text_limit() {
    let options = Options {
        base_address: Some(0),
        fill: 0x00,
        ..Options::default()
    };
    let mut img = text_image::open_with(dev(I8), options).unwrap();
    assert_eq!(img.base_address(), 0);
    assert_eq!(img.fill(), 0);
    assert_eq!(img.total_size(), 0x2000 + B.len() as u64);
    assert!(read(&mut img, 0, 0x100).iter().all(|&b| b == 0));
    assert_eq!(read(&mut img, 0x100, A.len()), A);
    assert!(
        read(&mut img, 0x100 + A.len() as u64, 64)
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(read(&mut img, 0x2000, B.len()), B);

    for base in [0x101, 0x2000, u64::MAX] {
        let options = Options {
            base_address: Some(base),
            ..Options::default()
        };
        assert!(matches!(
            text_image::open_with(dev(I8), options),
            Err(Error::InvalidArgument(_))
        ));
    }

    for (limit, ok) in [
        (I8.len() as u64, true),
        (I8.len() as u64 - 1, false),
        (0, false),
    ] {
        let options = Options {
            max_text_len: limit,
            ..Options::default()
        };
        assert_eq!(text_image::open_with(dev(I8), options.clone()).is_ok(), ok);
        assert_eq!(TextImage::from_text(I8, &options).is_ok(), ok);
    }
}

#[test]
fn device_is_read_only_and_seekable() {
    let mut img = open(S19);
    assert!(img.write(b"x").is_err());
    assert!(img.write_at(0, b"x").is_err());
    img.flush().unwrap();
    img.sync().unwrap();
    let size = img.total_size();
    assert_eq!(
        img.seek(SeekFrom::End(-(B.len() as i64))).unwrap(),
        size - 300
    );
    let mut buf = [0u8; 100];
    img.read_exact(&mut buf).unwrap();
    assert_eq!(buf, B[..100]);
    assert_eq!(img.seek(SeekFrom::Current(-50)).unwrap(), size - 250);
    img.read_exact(&mut buf).unwrap();
    assert_eq!(buf, B[50..150]);
    assert_eq!(img.seek(SeekFrom::Start(size + 10)).unwrap(), size + 10);
    assert_eq!(img.read(&mut buf).unwrap(), 0);
    assert!(img.seek(SeekFrom::Current(i64::MIN)).is_err());
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&img);
}

// ---- robustness ----

/// Open and, when that works, read both ends of the device.
fn exercise(text: &[u8]) {
    let mut d = MemoryBackend::from_bytes(text.to_vec());
    let _ = text_image::probe(&mut d);
    if let Ok(mut img) = text_image::open(Box::new(d)) {
        let size = img.total_size();
        assert!(size > 0 && size <= 1 << 32);
        let n = size.min(512) as usize;
        let mut buf = vec![0u8; n];
        img.read_at(0, &mut buf).unwrap();
        img.read_at(size - n as u64, &mut buf).unwrap();
        img.read_at(size / 2, &mut buf[..1]).unwrap();
        let _ = img.loaded_segments();
        let _ = img.header_text();
    }
}

#[test]
fn truncated_input_never_panics() {
    for &(text, _) in ALL {
        for len in (0..text.len()).step_by(13).chain(0..160) {
            exercise(&text[..len]);
        }
    }
}

#[test]
fn corrupted_input_never_panics() {
    for &(text, _) in ALL {
        let step = if text.len() > 3000 { 37 } else { 17 };
        for at in (0..text.len()).step_by(step).chain(0..90) {
            for value in [b'0', b'F', b'S', b':', b'@', b'q', b' ', b'\n', 0x00, 0xFF] {
                let mut bad = text.to_vec();
                bad[at] = value;
                exercise(&bad);
            }
        }
    }
    // Repeated address-moving records and binary noise.
    let mut noise = Vec::new();
    let mut seed = 99u32;
    for _ in 0..20_000 {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        noise.push((seed >> 16) as u8);
    }
    for prefix in [&b":"[..], b"S1", b"S3", b"@0\n", b""] {
        let mut data = prefix.to_vec();
        data.extend_from_slice(&noise);
        exercise(&data);
    }
    let mut jumps = String::new();
    for i in 0..4000u32 {
        jumps += &ihex(4, 0, &[(i * 37) as u8, (i * 101) as u8]);
        jumps += &ihex(0, (i * 7919) as u16, &[i as u8; 3]);
        jumps += &ihex(2, 0, &[(i * 13) as u8, (i * 3) as u8]);
        jumps += &ihex(0, (i * 257) as u16 | 0xFFF0, &[!i as u8; 32]);
    }
    exercise(jumps.as_bytes());
}

#[test]
fn opened_by_open_image() {
    let path = std::env::temp_dir().join(format!("fstool-text-image-{}.hex", std::process::id()));
    std::fs::write(&path, I32).unwrap();
    let mut want = open(I32);
    let mut got = fstool::block::open_image_read_only(&path).unwrap();
    assert_eq!(got.total_size(), want.total_size());
    let mut a = vec![0u8; want.total_size() as usize];
    let mut b = a.clone();
    want.read_at(0, &mut a).unwrap();
    got.read_at(0, &mut b).unwrap();
    assert!(a == b && a.iter().any(|&x| x != 0));
    let _ = std::fs::remove_file(path);
}
