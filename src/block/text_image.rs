//! Text encodings of binary images, decoded into a read-only block device.
//!
//! Firmware is often shipped not as raw bytes but as a text file of
//! addressed records. Three families are read here:
//!
//! - **Intel HEX** — `:LLAAAATT<data>CC` records, types 00 (data), 01 (end
//!   of file), 02/03 (extended segment address / start CS:IP, "I16HEX"),
//!   04/05 (extended linear address / start EIP, "I32HEX"). A file with
//!   only 00/01 records is "I8HEX". Per the Intel specification the load
//!   offset wraps inside the 64 KiB segment after a type 02 record and the
//!   linear address wraps at 4 GiB after a type 04 record.
//! - **Motorola S-record** — `S<t><count><address><data><sum>` records:
//!   S0 header, S1/S2/S3 data with 16/24/32-bit addresses (S19/S28/S37
//!   files), S5/S6 record counts (verified), S7/S8/S9 entry address.
//!   Several modules concatenated in one file are all loaded.
//! - **TI-TXT** — `@ADDR` section lines, lines of two-digit hex bytes and
//!   a `q` terminator.
//!
//! All decoded bytes live in one buffer in file order; a sorted list of
//! extents maps address ranges onto it, so the gaps between sections cost
//! nothing and a read binary-searches the extents. Where records overlap,
//! the one later in the file wins. Unloaded addresses read as the fill
//! byte (`0xFF`, erased flash, unless [`Options::fill`] says otherwise).
//!
//! The device starts at the lowest loaded address unless
//! [`Options::base_address`] names another origin, and ends after the
//! highest loaded byte. Blank lines, leading/trailing blanks, CRLF/LF/CR
//! line ends and a DOS Ctrl-Z are tolerated; anything after an Intel HEX
//! end-of-file record or the TI-TXT `q` is ignored. A file without a
//! terminator is still loaded ([`TextImage::is_terminated`] tells).

use super::BlockDevice;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom, Write};

/// Default for [`Options::max_span`]: the whole 32-bit address space.
pub const DEFAULT_MAX_SPAN: u64 = 1 << 32;
/// Default for [`Options::max_text_len`].
pub const DEFAULT_MAX_TEXT_LEN: u64 = 256 << 20;

/// How much of the input [`probe`] looks at.
const PROBE_WINDOW: usize = 4096;
/// Most bytes one record encodes: an Intel HEX record with 255 data bytes
/// (count, two offset bytes, type, data, checksum).
const RECORD_MAX: usize = 260;

/// The text encoding family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// Intel HEX (`:` records).
    IntelHex,
    /// Motorola S-record (`S` records).
    SRecord,
    /// Texas Instruments TI-TXT (`@ADDR` sections).
    TiTxt,
}

/// What a decoded file turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Variant {
    /// Intel HEX with data and end-of-file records only (16-bit addresses).
    I8Hex,
    /// Intel HEX with segment records (types 02/03) and no linear ones.
    I16Hex,
    /// Intel HEX with linear records (types 04/05).
    I32Hex,
    /// S-record whose widest data record is S1 (16-bit addresses).
    S19,
    /// S-record whose widest data record is S2 (24-bit addresses).
    S28,
    /// S-record whose widest data record is S3 (32-bit addresses).
    S37,
    /// TI-TXT.
    TiTxt,
}

impl Variant {
    /// The family this variant belongs to.
    pub fn format(self) -> Format {
        match self {
            Variant::I8Hex | Variant::I16Hex | Variant::I32Hex => Format::IntelHex,
            Variant::S19 | Variant::S28 | Variant::S37 => Format::SRecord,
            Variant::TiTxt => Format::TiTxt,
        }
    }
}

/// What the file cannot say for itself.
#[derive(Debug, Clone)]
pub struct Options {
    /// Decode as this format instead of detecting it from the first record.
    pub format: Option<Format>,
    /// Address that maps to device offset 0. `None` — the default — uses
    /// the lowest loaded address. An address above the lowest loaded one
    /// is refused with [`Error::InvalidArgument`].
    pub base_address: Option<u64>,
    /// Value of every byte the file does not load. Default `0xFF`.
    pub fill: u8,
    /// Largest distance from the base address to the end of the highest
    /// loaded byte, which is the size of the device. An image spanning
    /// more is refused. Default [`DEFAULT_MAX_SPAN`] (4 GiB).
    pub max_span: u64,
    /// Longest input text accepted, in bytes; decoding holds the text and
    /// the decoded bytes (under half of it) in memory. Default
    /// [`DEFAULT_MAX_TEXT_LEN`] (256 MiB).
    pub max_text_len: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            format: None,
            base_address: None,
            fill: 0xFF,
            max_span: DEFAULT_MAX_SPAN,
            max_text_len: DEFAULT_MAX_TEXT_LEN,
        }
    }
}

/// A contiguous run of loaded addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// Absolute address of the first byte.
    pub address: u64,
    /// Number of bytes.
    pub len: u64,
}

/// `len` bytes at `addr`, stored at `off` in the decoded buffer.
#[derive(Debug, Clone, Copy)]
struct Extent {
    addr: u64,
    len: u64,
    off: usize,
}

/// A decoded Intel HEX, S-record or TI-TXT file.
#[derive(Debug)]
pub struct TextImage {
    data: Vec<u8>,
    /// Sorted by address, disjoint.
    extents: Vec<Extent>,
    base: u64,
    size: u64,
    fill: u8,
    variant: Variant,
    entry: Option<u64>,
    start_segment: Option<(u16, u16)>,
    header: Option<Vec<u8>>,
    terminated: bool,
    cursor: u64,
}

fn invalid(what: impl core::fmt::Display) -> Error {
    Error::InvalidImage(format!("text image: {what}"))
}

type Line<T> = core::result::Result<T, &'static str>;

/// Decoded bytes in file order plus the address map over them.
#[derive(Default)]
struct Loader {
    data: Vec<u8>,
    /// start address -> (length, offset in `data`); disjoint ranges.
    map: BTreeMap<u64, (u64, usize)>,
    entry: Option<u64>,
    start_segment: Option<(u16, u16)>,
    header: Option<Vec<u8>>,
    terminated: bool,
}

impl Loader {
    /// Load `bytes` at `addr`, replacing whatever was loaded there before.
    /// Addresses stay far below `u64::MAX`: no format reaches past 2^32
    /// plus the length of the text.
    fn push(&mut self, addr: u64, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let off = self.data.len();
        self.data.extend_from_slice(bytes);
        let len = bytes.len() as u64;
        let end = addr + len;
        let mut extend = None;
        if let Some((&ps, &(pl, po))) = self.map.range(..addr).next_back() {
            let pe = ps + pl;
            if pe > addr {
                // The earlier run is cut where this one starts; what lies
                // beyond this one's end survives as a run of its own.
                self.map.insert(ps, (addr - ps, po));
                if pe > end {
                    self.map.insert(end, (pe - end, po + (end - ps) as usize));
                }
            } else if pe == addr && po + pl as usize == off {
                extend = Some((ps, pl, po));
            }
        }
        while let Some((&s, &(l, o))) = self.map.range(addr..end).next() {
            self.map.remove(&s);
            if s + l > end {
                self.map.insert(end, (s + l - end, o + (end - s) as usize));
            }
        }
        match extend {
            // Sequential records, the usual case, grow one run.
            Some((ps, pl, po)) => self.map.insert(ps, (pl + len, po)),
            None => self.map.insert(addr, (len, off)),
        };
    }
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decode the hex pairs of `text` into `out`.
fn decode_hex<'a>(text: &[u8], out: &'a mut [u8; RECORD_MAX]) -> Option<&'a [u8]> {
    if !text.len().is_multiple_of(2) || text.len() / 2 > RECORD_MAX {
        return None;
    }
    for (pair, slot) in text.chunks_exact(2).zip(out.iter_mut()) {
        let &[hi, lo] = pair else { return None };
        *slot = (hex_val(hi)? << 4) | hex_val(lo)?;
    }
    out.get(..text.len() / 2)
}

fn is_blank(b: &u8) -> bool {
    b.is_ascii_whitespace() || *b == 0x1A
}

/// The non-blank lines of `text`, trimmed, with their 1-based line number
/// (counted in LF-terminated lines).
fn lines(text: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    text.split(|&b| b == b'\n')
        .enumerate()
        .flat_map(|(i, l)| l.split(|&b| b == b'\r').map(move |l| (i + 1, l)))
        .filter_map(|(no, mut l)| {
            while let [first, rest @ ..] = l
                && is_blank(first)
            {
                l = rest;
            }
            while let [rest @ .., last] = l
                && is_blank(last)
            {
                l = rest;
            }
            (!l.is_empty()).then_some((no, l))
        })
}

struct IhexRecord<'a> {
    kind: u8,
    offset: u16,
    payload: &'a [u8],
}

fn ihex_record<'a>(line: &[u8], buf: &'a mut [u8; RECORD_MAX]) -> Line<IhexRecord<'a>> {
    let body = line
        .strip_prefix(b":")
        .ok_or("record does not start with ':'")?;
    let bytes = decode_hex(body, buf).ok_or("malformed hex digits")?;
    let &[count, hi, lo, kind, ref rest @ ..] = bytes else {
        return Err("record is too short");
    };
    let Some((_, payload)) = rest.split_last() else {
        return Err("record is too short");
    };
    if payload.len() != usize::from(count) {
        return Err("record length does not match its byte count");
    }
    if bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b)) != 0 {
        return Err("bad checksum");
    }
    Ok(IhexRecord {
        kind,
        offset: u16::from_be_bytes([hi, lo]),
        payload,
    })
}

struct SrecRecord<'a> {
    /// The digit after `S`, 0..=9 without 4.
    kind: u8,
    address: u32,
    payload: &'a [u8],
}

fn srec_record<'a>(line: &[u8], buf: &'a mut [u8; RECORD_MAX]) -> Line<SrecRecord<'a>> {
    let &[b'S', digit @ b'0'..=b'9', ref body @ ..] = line else {
        return Err("record does not start with 'S' and a digit");
    };
    let kind = digit - b'0';
    let address_len = match kind {
        0 | 1 | 5 | 9 => 2,
        2 | 6 | 8 => 3,
        3 | 7 => 4,
        _ => return Err("reserved record type S4"),
    };
    let bytes = decode_hex(body, buf).ok_or("malformed hex digits")?;
    let Some((&count, rest)) = bytes.split_first() else {
        return Err("record is too short");
    };
    if rest.len() != usize::from(count) {
        return Err("record length does not match its byte count");
    }
    if bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b)) != 0xFF {
        return Err("bad checksum");
    }
    let Some((address, rest)) = rest.split_at_checked(address_len) else {
        return Err("record is too short");
    };
    let Some((_, payload)) = rest.split_last() else {
        return Err("record is too short");
    };
    Ok(SrecRecord {
        kind,
        address: address.iter().fold(0, |a, &b| (a << 8) | u32::from(b)),
        payload,
    })
}

enum TiLine {
    Address(u64),
    Data,
    End,
}

/// Classify a TI-TXT line; the bytes of a data line are appended to `out`.
fn titxt_line(line: &[u8], out: &mut Vec<u8>) -> Line<TiLine> {
    if let Some(digits) = line.strip_prefix(b"@") {
        if digits.is_empty() || digits.len() > 8 {
            return Err("malformed section address");
        }
        let mut addr = 0u64;
        for &d in digits {
            addr = (addr << 4) | u64::from(hex_val(d).ok_or("malformed section address")?);
        }
        return Ok(TiLine::Address(addr));
    }
    if line.eq_ignore_ascii_case(b"q") {
        return Ok(TiLine::End);
    }
    for token in line.split(u8::is_ascii_whitespace) {
        match *token {
            [] => {}
            [hi, lo] => out.push(
                (hex_val(hi).ok_or("malformed hex byte")? << 4)
                    | hex_val(lo).ok_or("malformed hex byte")?,
            ),
            _ => return Err("malformed hex byte"),
        }
    }
    Ok(TiLine::Data)
}

fn parse_ihex(text: &[u8], ld: &mut Loader) -> Result<Variant> {
    enum Mode {
        /// Upper linear base address (type 04), already shifted.
        Linear(u64),
        /// Segment base address (type 02), already shifted.
        Segment(u64),
    }
    let mut mode = Mode::Linear(0);
    let (mut segmented, mut linear) = (false, false);
    let mut buf = [0u8; RECORD_MAX];
    for (no, line) in lines(text) {
        let bad = |what: &str| invalid(format_args!("Intel HEX line {no}: {what}"));
        let rec = ihex_record(line, &mut buf).map_err(bad)?;
        let offset = u64::from(rec.offset);
        match (rec.kind, rec.payload) {
            (0, payload) => {
                // Bytes up to the wrap point, then the rest from the
                // start of the segment / of the address space.
                let (start, room, restart) = match mode {
                    Mode::Segment(base) => (base + offset, 0x1_0000 - offset, base),
                    Mode::Linear(base) => (base + offset, (1 << 32) - (base + offset), 0),
                };
                let first = room.min(payload.len() as u64) as usize;
                let (head, tail) = payload.split_at_checked(first).unwrap_or((payload, &[]));
                ld.push(start, head);
                ld.push(restart, tail);
            }
            (1, []) => {
                ld.terminated = true;
                break;
            }
            (2, &[hi, lo]) => {
                mode = Mode::Segment(u64::from(u16::from_be_bytes([hi, lo])) << 4);
                segmented = true;
            }
            (3, &[a, b, c, d]) => {
                let (cs, ip) = (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
                ld.start_segment = Some((cs, ip));
                ld.entry = Some((u64::from(cs) << 4) + u64::from(ip));
                segmented = true;
            }
            (4, &[hi, lo]) => {
                mode = Mode::Linear(u64::from(u16::from_be_bytes([hi, lo])) << 16);
                linear = true;
            }
            (5, &[a, b, c, d]) => {
                ld.entry = Some(u64::from(u32::from_be_bytes([a, b, c, d])));
                linear = true;
            }
            (1..=5, _) => return Err(bad("wrong data length for the record type")),
            _ => return Err(bad("unknown record type")),
        }
    }
    Ok(if linear {
        Variant::I32Hex
    } else if segmented {
        Variant::I16Hex
    } else {
        Variant::I8Hex
    })
}

fn parse_srec(text: &[u8], ld: &mut Loader) -> Result<Variant> {
    let mut widest = 1;
    // Data records since the start of the file or the last terminator.
    let mut records = 0u64;
    let mut buf = [0u8; RECORD_MAX];
    for (no, line) in lines(text) {
        let bad = |what: &str| invalid(format_args!("S-record line {no}: {what}"));
        let rec = srec_record(line, &mut buf).map_err(bad)?;
        match (rec.kind, rec.payload) {
            (0, payload) => {
                if ld.header.is_none() {
                    ld.header = Some(payload.to_vec());
                }
            }
            (1..=3, payload) => {
                ld.push(u64::from(rec.address), payload);
                records += 1;
                widest = widest.max(rec.kind);
            }
            (5 | 6, []) => {
                if u64::from(rec.address) != records {
                    return Err(bad("record count does not match the data records"));
                }
            }
            (7..=9, []) => {
                if !ld.terminated {
                    ld.entry = Some(u64::from(rec.address));
                }
                ld.terminated = true;
                records = 0;
            }
            _ => return Err(bad("unexpected data in a count or termination record")),
        }
    }
    Ok(match widest {
        1 => Variant::S19,
        2 => Variant::S28,
        _ => Variant::S37,
    })
}

fn parse_titxt(text: &[u8], ld: &mut Loader) -> Result<Variant> {
    let mut addr = None;
    let mut bytes = Vec::new();
    for (no, line) in lines(text) {
        let bad = |what: &str| invalid(format_args!("TI-TXT line {no}: {what}"));
        bytes.clear();
        match titxt_line(line, &mut bytes).map_err(bad)? {
            TiLine::Address(a) => addr = Some(a),
            TiLine::End => {
                ld.terminated = true;
                break;
            }
            TiLine::Data => {
                let Some(a) = &mut addr else {
                    return Err(bad("data before the first @address line"));
                };
                ld.push(*a, &bytes);
                *a += bytes.len() as u64;
            }
        }
    }
    Ok(Variant::TiTxt)
}

/// The format the first record of `text` announces.
fn sniff(text: &[u8]) -> Option<Format> {
    match lines(text).next()?.1.first()? {
        b':' => Some(Format::IntelHex),
        b'S' => Some(Format::SRecord),
        b'@' => Some(Format::TiTxt),
        _ => None,
    }
}

/// Whether every complete line of the start of a file is a valid record
/// of one format. `truncated`: `window` is not the whole file.
fn detect(mut window: &[u8], truncated: bool) -> Option<Format> {
    if truncated {
        // The last line may be cut short; no record is as long as the
        // window, so a window without a line end is not ours.
        let end = window.iter().rposition(|&b| b == b'\n' || b == b'\r')?;
        window = window.get(..end)?;
    }
    let format = sniff(window)?;
    let mut buf = [0u8; RECORD_MAX];
    match format {
        Format::IntelHex => {
            for (_, line) in lines(window) {
                match ihex_record(line, &mut buf).ok()?.kind {
                    1 => break,
                    0 | 2..=5 => {}
                    _ => return None,
                }
            }
        }
        Format::SRecord => {
            for (_, line) in lines(window) {
                srec_record(line, &mut buf).ok()?;
            }
        }
        Format::TiTxt => {
            let mut bytes = Vec::new();
            let mut ended = false;
            for (_, line) in lines(window) {
                if matches!(titxt_line(line, &mut bytes).ok()?, TiLine::End) {
                    ended = true;
                    break;
                }
            }
            // "@1234" alone is too little to go by.
            if bytes.is_empty() || (!ended && !truncated && bytes.len() < 2) {
                return None;
            }
        }
    }
    Some(format)
}

/// Whether `dev` holds Intel HEX, S-record or TI-TXT text. Reads the
/// first 4 KiB and checks every complete line in it, checksums included;
/// binary data and other text are never claimed.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    Ok(probe_format(dev)?.is_some())
}

/// Like [`probe`], telling which format was recognised.
pub fn probe_format(dev: &mut dyn BlockDevice) -> Result<Option<Format>> {
    let len = dev.total_size();
    let mut buf = [0u8; PROBE_WINDOW];
    let n = len.min(PROBE_WINDOW as u64) as usize;
    let Some(window) = buf.get_mut(..n) else {
        return Ok(None);
    };
    if dev.read_at(0, window).is_err() {
        return Ok(None);
    }
    Ok(detect(window, len > n as u64))
}

/// Decode the text on `dev` with default [`Options`].
pub fn open(dev: Box<dyn BlockDevice>) -> Result<TextImage> {
    open_with(dev, Options::default())
}

/// Decode the text on `dev`.
pub fn open_with(mut dev: Box<dyn BlockDevice>, options: Options) -> Result<TextImage> {
    let len = dev.total_size();
    let size = usize::try_from(len)
        .ok()
        .filter(|_| len <= options.max_text_len)
        .ok_or_else(|| too_long(len, &options))?;
    let mut text = Vec::new();
    text.try_reserve_exact(size)
        .map_err(|_| invalid("out of memory reading the text"))?;
    text.resize(size, 0);
    dev.read_at(0, &mut text)?;
    drop(dev);
    TextImage::from_text(&text, &options)
}

fn too_long(len: u64, options: &Options) -> Error {
    invalid(format_args!(
        "input of {len} bytes exceeds the limit of {} bytes",
        options.max_text_len
    ))
}

impl TextImage {
    /// Decode `text`, the whole content of a file.
    pub fn from_text(text: &[u8], options: &Options) -> Result<Self> {
        if text.len() as u64 > options.max_text_len {
            return Err(too_long(text.len() as u64, options));
        }
        let format = match options.format {
            Some(f) => f,
            None => sniff(text).ok_or_else(|| {
                invalid("not Intel HEX, S-record or TI-TXT (unknown first record)")
            })?,
        };
        let mut ld = Loader::default();
        let variant = match format {
            Format::IntelHex => parse_ihex(text, &mut ld)?,
            Format::SRecord => parse_srec(text, &mut ld)?,
            Format::TiTxt => parse_titxt(text, &mut ld)?,
        };
        let extents: Vec<Extent> = ld
            .map
            .iter()
            .map(|(&addr, &(len, off))| Extent { addr, len, off })
            .collect();
        let (Some(first), Some(last)) = (extents.first(), extents.last()) else {
            return Err(invalid("the file loads no data"));
        };
        let base = options.base_address.unwrap_or(first.addr);
        if base > first.addr {
            return Err(Error::InvalidArgument(format!(
                "text image: base address {base:#x} is above the lowest loaded address {:#x}",
                first.addr
            )));
        }
        let size = last.addr + last.len - base;
        if size > options.max_span {
            return Err(invalid(format_args!(
                "image spans {size:#x} bytes from {base:#x}, more than the limit of {:#x}",
                options.max_span
            )));
        }
        let mut data = ld.data;
        data.shrink_to_fit();
        Ok(Self {
            data,
            extents,
            base,
            size,
            fill: options.fill,
            variant,
            entry: ld.entry,
            start_segment: ld.start_segment,
            header: ld.header,
            terminated: ld.terminated,
            cursor: 0,
        })
    }

    /// Which format and flavour the file was.
    pub fn variant(&self) -> Variant {
        self.variant
    }

    /// The address at device offset 0.
    pub fn base_address(&self) -> u64 {
        self.base
    }

    /// The contiguous runs of loaded addresses, ascending.
    pub fn loaded_segments(&self) -> Vec<Segment> {
        let mut out: Vec<Segment> = Vec::new();
        for e in &self.extents {
            match out.last_mut() {
                Some(s) if s.address + s.len == e.addr => s.len += e.len,
                _ => out.push(Segment {
                    address: e.addr,
                    len: e.len,
                }),
            }
        }
        out
    }

    /// Number of bytes the file loads (overlapped bytes counted once).
    pub fn loaded_len(&self) -> u64 {
        self.extents.iter().map(|e| e.len).sum()
    }

    /// The execution start address: Intel HEX type 05 (EIP) or type 03
    /// (`CS * 16 + IP`), or the address of the first S7/S8/S9 record
    /// (which is 0 in files that name none). TI-TXT has none.
    pub fn entry_address(&self) -> Option<u64> {
        self.entry
    }

    /// `(CS, IP)` of an Intel HEX start segment address record (type 03).
    pub fn start_segment(&self) -> Option<(u16, u16)> {
        self.start_segment
    }

    /// The data of the first S0 record, as stored.
    pub fn header(&self) -> Option<&[u8]> {
        self.header.as_deref()
    }

    /// The first S0 record as text: trailing NULs and blanks dropped,
    /// non-UTF-8 bytes replaced.
    pub fn header_text(&self) -> Option<String> {
        let mut h = self.header.as_deref()?;
        while let [rest @ .., last] = h
            && (*last == 0 || last.is_ascii_whitespace())
        {
            h = rest;
        }
        Some(String::from_utf8_lossy(h).into_owned())
    }

    /// Whether the file ended with its terminator (Intel HEX type 01, an
    /// S7/S8/S9 record, TI-TXT `q`). `false` suggests a truncated file.
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    /// The value unloaded bytes read as.
    pub fn fill(&self) -> u8 {
        self.fill
    }
}

impl BlockDevice for TextImage {
    fn block_size(&self) -> u32 {
        512
    }

    fn total_size(&self) -> u64 {
        self.size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let size = self.size;
        let len = buf.len() as u64;
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(Error::OutOfBounds { offset, len, size });
        }
        buf.fill(self.fill);
        let start = self.base + offset;
        let end = start + len;
        let first = self.extents.partition_point(|e| e.addr + e.len <= start);
        for e in self.extents.get(first..).unwrap_or_default() {
            if e.addr >= end {
                break;
            }
            let from = start.max(e.addr);
            let to = end.min(e.addr + e.len);
            let n = (to - from) as usize;
            let src = e.off + (from - e.addr) as usize;
            let dst = (from - start) as usize;
            match (self.data.get(src..src + n), buf.get_mut(dst..dst + n)) {
                (Some(src), Some(dst)) => dst.copy_from_slice(src),
                _ => return Err(invalid("internal range")),
            }
        }
        Ok(())
    }
}

impl Read for TextImage {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.size.saturating_sub(self.cursor).min(buf.len() as u64) as usize;
        if n != 0 {
            self.read_at(self.cursor, &mut buf[..n])
                .map_err(io::Error::other)?;
            self.cursor += n as u64;
        }
        Ok(n)
    }
}

impl Write for TextImage {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only text image",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for TextImage {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.cursor = match pos {
            SeekFrom::Start(pos) => Some(pos),
            SeekFrom::Current(n) => self.cursor.checked_add_signed(n),
            SeekFrom::End(n) => self.size.checked_add_signed(n),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid seek"))?;
        Ok(self.cursor)
    }
}
