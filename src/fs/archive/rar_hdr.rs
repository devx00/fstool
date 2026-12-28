//! RAR container parsing: the RAR 1.3/1.4 layout (`RE~^`), the RAR 1.5–4.x
//! block chain (`Rar!\x1a\x07\x00`) and the RAR 5 block chain
//! (`Rar!\x1a\x07\x01\x00`), including encrypted headers. Each volume is
//! reduced to a flat list of [`RawFile`]s; `rar.rs` stitches volumes and
//! split files together.

#![allow(clippy::type_complexity, clippy::unnecessary_lazy_evaluations)]

use super::rar_crypt::{self as crypt, Cipher, Rar5Keys};
use crate::block::BlockDevice;
use crate::fs::archive::EntryKind;
use crate::fs::archive::reader::ReadAhead;
use crate::{Error, Result};

pub(super) const SIG_OLD: &[u8] = b"RE~^";
pub(super) const SIG_4: &[u8] = b"Rar!\x1a\x07\x00";
pub(super) const SIG_5: &[u8] = b"Rar!\x1a\x07\x01\x00";

/// How far into the device a self-extracting stub may push the archive.
const MAX_SFX: u64 = 1024 * 1024;
/// RAR 5 header sizes are vints of at most three bytes.
const MAX_HEADER_5: u64 = 2 * 1024 * 1024;
/// Longest link target read out of a member's data.
pub(super) const MAX_LINK: u64 = 8192;
/// Cap on parsed entries per volume.
const MAX_ENTRIES: usize = 4_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Old,
    V4,
    V5,
}

/// Which decompressor a member needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    V15,
    V20,
    V29,
    /// RAR 5; `wide` selects the RAR 7 distance alphabet.
    V50 {
        wide: bool,
    },
    Unknown(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Hash {
    None,
    Crc32(u32),
    Blake2sp([u8; 32]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Crypt {
    Rar13,
    Rar15,
    Rar20,
    Rar30 {
        salt: Option<[u8; 8]>,
    },
    Rar50 {
        salt: [u8; 16],
        iv: [u8; 16],
        lg2: u8,
        check: Option<[u8; 8]>,
        /// Stored checksums are HMAC-tweaked with the hash key.
        tweak: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LinkKind {
    Symlink,
    HardLink,
    /// A file stored once and referenced again (`rar -oi`).
    Copy,
}

#[derive(Debug, Clone)]
pub(super) struct RawFile {
    /// Path with `/` separators, not yet normalised.
    pub name: String,
    pub kind: EntryKind,
    pub unp_size: Option<u64>,
    pub data_off: u64,
    pub pack_size: u64,
    pub split_before: bool,
    pub split_after: bool,
    pub solid: bool,
    pub stored: bool,
    pub family: Family,
    pub dict: u64,
    pub mode: u16,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mtime: u64,
    pub atime: u64,
    pub ctime: u64,
    pub hash: Hash,
    pub crypt: Option<Crypt>,
    pub link: Option<(LinkKind, String)>,
    /// RAR 4 Unix symlink: the member's data is the target.
    pub link_in_data: bool,
}

#[derive(Debug, Default)]
pub(super) struct Volume {
    pub files: Vec<RawFile>,
    pub is_volume: bool,
    pub solid: bool,
    /// RAR 5 volume number (0 for the first volume).
    pub number: Option<u64>,
    pub first_volume: bool,
    /// `name.partN.rar` naming rather than `.rar`, `.r00`, `.r01`…
    pub new_numbering: bool,
    pub headers_encrypted: bool,
    /// The end-of-archive block says another volume follows.
    pub more_volumes: bool,
}

pub(super) fn needs_password() -> Error {
    Error::InvalidArgument("rar: archive is encrypted; a password is required".into())
}

pub(super) fn wrong_password() -> Error {
    Error::InvalidArgument("rar: wrong password".into())
}

/// Locate the archive signature: at offset 0, or behind a self-extracting
/// stub within the first [`MAX_SFX`] bytes.
pub(super) fn find_signature(dev: &mut dyn BlockDevice) -> Result<Option<(u64, Format)>> {
    let size = dev.total_size();
    let mut head = [0u8; 8];
    let n = size.min(8) as usize;
    dev.read_at(0, &mut head[..n])?;
    let head = &head[..n];
    if head.starts_with(SIG_5) {
        return Ok(Some((0, Format::V5)));
    }
    if head.starts_with(SIG_4) {
        return Ok(Some((0, Format::V4)));
    }
    if head.starts_with(SIG_OLD) {
        return Ok(Some((0, Format::Old)));
    }
    // Only executables carry a stub.
    if !head.starts_with(b"MZ") && !head.starts_with(b"\x7fELF") {
        return Ok(None);
    }
    let span = size.min(MAX_SFX) as usize;
    let mut buf = vec![0u8; span];
    dev.read_at(0, &mut buf)?;
    let mut i = 0usize;
    while let Some(off) = buf
        .get(i..)
        .and_then(|b| b.windows(6).position(|w| w == b"Rar!\x1a\x07"))
    {
        let at = i + off;
        match buf.get(at + 6) {
            Some(0) => return Ok(Some((at as u64, Format::V4))),
            Some(1) if buf.get(at + 7) == Some(&0) => return Ok(Some((at as u64, Format::V5))),
            _ => i = at + 1,
        }
    }
    Ok(None)
}

struct Scan<'a> {
    dev: &'a mut dyn BlockDevice,
    ra: ReadAhead,
    size: u64,
}

impl Scan<'_> {
    /// `n` bytes at `pos`, or `None` when they run past the device.
    fn bytes(&mut self, pos: u64, n: usize) -> Result<Option<Vec<u8>>> {
        match pos.checked_add(n as u64) {
            Some(end) if end <= self.size => Ok(Some(self.ra.read_vec(self.dev, pos, n)?)),
            _ => Ok(None),
        }
    }
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// MS-DOS date/time to seconds since the epoch, read as UTC.
fn dos_time(t: u32) -> u64 {
    let sec = ((t & 0x1F) * 2) as u64;
    let min = ((t >> 5) & 0x3F) as u64;
    let hour = ((t >> 11) & 0x1F) as u64;
    let day = ((t >> 16) & 0x1F).max(1) as i64;
    let month = ((t >> 21) & 0x0F).clamp(1, 12) as i64;
    let year = ((t >> 25) & 0x7F) as i64 + 1980;
    // Days from civil date (proleptic Gregorian).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days.max(0) as u64) * 86_400 + hour * 3600 + min * 60 + sec
}

fn dos_mode(attr: u32, dir: bool) -> u16 {
    let base = if dir { 0o755 } else { 0o644 };
    if attr & 0x01 != 0 {
        base & !0o222
    } else {
        base
    }
}

fn unix_kind(mode: u32) -> Option<EntryKind> {
    Some(match mode & 0o170000 {
        0o040000 => EntryKind::Dir,
        0o120000 => EntryKind::Symlink,
        0o020000 => EntryKind::Char,
        0o060000 => EntryKind::Block,
        0o010000 => EntryKind::Fifo,
        0o140000 => EntryKind::Socket,
        0o100000 => EntryKind::Regular,
        _ => return None,
    })
}

// ───────────────────────────── RAR 1.3 / 1.4 ─────────────────────────────

pub(super) fn parse_old(dev: &mut dyn BlockDevice, start: u64) -> Result<Volume> {
    let mut scan = Scan {
        size: dev.total_size(),
        ra: ReadAhead::new(dev),
        dev,
    };
    let mut vol = Volume::default();
    let Some(main) = scan.bytes(start, 7)? else {
        return Ok(vol);
    };
    let head_size = le16(&main, 4).unwrap_or(0) as u64;
    let flags = main[6];
    vol.is_volume = flags & 0x01 != 0;
    vol.solid = flags & 0x08 != 0;
    if head_size < 7 {
        return Ok(vol);
    }
    let mut pos = start + head_size;
    while vol.files.len() < MAX_ENTRIES {
        let Some(h) = scan.bytes(pos, 21)? else {
            break;
        };
        let pack_size = le32(&h, 0).unwrap_or(0) as u64;
        let unp_size = le32(&h, 4).unwrap_or(0) as u64;
        let head_size = le16(&h, 10).unwrap_or(0) as u64;
        let time = le32(&h, 12).unwrap_or(0);
        let attr = h[16] as u32;
        let flags = h[17];
        let name_len = h[19] as usize;
        let method = h[20];
        if head_size < 21 + name_len as u64 {
            break;
        }
        let Some(name) = scan.bytes(pos + 21, name_len)? else {
            break;
        };
        let data_off = pos + head_size;
        let Some(next) = data_off.checked_add(pack_size) else {
            break;
        };
        if next > scan.size {
            break;
        }
        let dir = attr & 0x10 != 0;
        let first = vol.files.is_empty();
        vol.files.push(RawFile {
            name: String::from_utf8_lossy(&name).replace('\\', "/"),
            kind: if dir {
                EntryKind::Dir
            } else {
                EntryKind::Regular
            },
            unp_size: Some(unp_size),
            data_off,
            pack_size,
            split_before: flags & 0x01 != 0,
            split_after: flags & 0x02 != 0,
            solid: vol.solid && !first,
            stored: method == 0,
            family: Family::V15,
            dict: 0x10000,
            mode: dos_mode(attr, dir),
            uid: None,
            gid: None,
            mtime: dos_time(time),
            atime: 0,
            ctime: 0,
            // The format's 16-bit checksum is not verified: no RAR 1.3
            // archive was available to confirm its definition, and a wrong
            // check would reject good data.
            hash: Hash::None,
            crypt: (flags & 0x04 != 0).then_some(Crypt::Rar13),
            link: None,
            link_in_data: false,
        });
        pos = next;
    }
    Ok(vol)
}

// ───────────────────────────── RAR 1.5 – 4.x ─────────────────────────────

const T4_MAIN: u8 = 0x73;
const T4_FILE: u8 = 0x74;
const T4_SERVICE: u8 = 0x7A;
const T4_END: u8 = 0x7B;

pub(super) fn parse4(
    dev: &mut dyn BlockDevice,
    start: u64,
    password: Option<&str>,
) -> Result<Volume> {
    let mut scan = Scan {
        size: dev.total_size(),
        ra: ReadAhead::new(dev),
        dev,
    };
    let mut vol = Volume::default();
    let mut pos = start + SIG_4.len() as u64;
    let mut seen_file = false;
    while vol.files.len() < MAX_ENTRIES {
        let (hdr, disk_len) = if vol.headers_encrypted {
            let Some(pw) = password else {
                return Err(needs_password());
            };
            let Some(salt) = scan.bytes(pos, 8)? else {
                break;
            };
            let salt: [u8; 8] = salt.as_slice().try_into().unwrap_or([0; 8]);
            let (key, iv) = crypt::rar3_kdf(pw, Some(&salt));
            let mut cipher = Cipher::aes128(&key, &iv)?;
            let Some(mut first) = scan.bytes(pos + 8, 16)? else {
                break;
            };
            cipher.decrypt(&mut first)?;
            let head_size = le16(&first, 5).unwrap_or(0) as usize;
            if head_size < 7 {
                return Err(wrong_password());
            }
            let padded = head_size.div_ceil(16) * 16;
            let mut hdr = first;
            if padded > 16 {
                let Some(mut rest) = scan.bytes(pos + 24, padded - 16)? else {
                    return Err(wrong_password());
                };
                cipher.decrypt(&mut rest)?;
                hdr.extend_from_slice(&rest);
            }
            hdr.truncate(head_size);
            let crc = crate::crc::crc32(&hdr[2..]) as u16;
            if le16(&hdr, 0) != Some(crc) {
                return Err(wrong_password());
            }
            (hdr, 8 + padded as u64)
        } else {
            let Some(h7) = scan.bytes(pos, 7)? else {
                break;
            };
            let head_size = le16(&h7, 5).unwrap_or(0) as usize;
            if head_size < 7 {
                break;
            }
            let Some(hdr) = scan.bytes(pos, head_size)? else {
                break;
            };
            (hdr, head_size as u64)
        };
        let kind = hdr[2];
        let flags = le16(&hdr, 3).unwrap_or(0);
        let mut data_size = if flags & 0x8000 != 0 || kind == T4_FILE || kind == T4_SERVICE {
            le32(&hdr, 7).unwrap_or(0) as u64
        } else {
            0
        };
        let data_off = pos + disk_len;
        match kind {
            T4_MAIN => {
                vol.is_volume = flags & 0x0001 != 0;
                vol.solid = flags & 0x0008 != 0;
                vol.new_numbering = flags & 0x0010 != 0;
                vol.headers_encrypted = flags & 0x0080 != 0;
                vol.first_volume = flags & 0x0100 != 0;
                data_size = 0;
            }
            T4_FILE | T4_SERVICE => {
                if flags & 0x100 != 0 {
                    data_size |= (le32(&hdr, 32).unwrap_or(0) as u64) << 32;
                }
                if kind == T4_FILE
                    && let Some(mut f) = file4(&hdr, flags, data_off, data_size)
                {
                    if matches!(f.family, Family::V15) {
                        f.solid = vol.solid && seen_file;
                    }
                    seen_file = true;
                    vol.files.push(f);
                }
            }
            T4_END => {
                vol.more_volumes = flags & 0x0001 != 0;
                break;
            }
            _ => {}
        }
        let Some(next) = data_off.checked_add(data_size) else {
            break;
        };
        if next > scan.size {
            // The last member's data is cut short; keep the entry so the
            // listing is complete and reading it reports the truncation.
            break;
        }
        pos = next;
    }
    Ok(vol)
}

fn file4(hdr: &[u8], flags: u16, data_off: u64, pack_size: u64) -> Option<RawFile> {
    let unp_low = le32(hdr, 11)?;
    let host_os = *hdr.get(15)?;
    let crc = le32(hdr, 16)?;
    let time = le32(hdr, 20)?;
    let unp_ver = *hdr.get(24)?;
    let method = *hdr.get(25)?;
    let name_len = le16(hdr, 26)? as usize;
    let attr = le32(hdr, 28)?;
    let mut at = 32usize;
    let mut unp_size = unp_low as u64;
    let mut unknown = unp_low == u32::MAX;
    if flags & 0x100 != 0 {
        let high = le32(hdr, 36)?;
        unp_size |= (high as u64) << 32;
        unknown = unknown && high == u32::MAX;
        at = 40;
    }
    let raw_name = hdr.get(at..at + name_len)?;
    at += name_len;
    let name = if flags & 0x200 != 0 {
        name4_unicode(raw_name)
    } else {
        String::from_utf8_lossy(raw_name).into_owned()
    }
    .replace('\\', "/");
    let mut salt = None;
    if flags & 0x400 != 0 {
        salt = Some(<[u8; 8]>::try_from(hdr.get(at..at + 8)?).ok()?);
        at += 8;
    }
    let mut mtime = dos_time(time);
    let mut ctime = 0u64;
    let mut atime = 0u64;
    if flags & 0x1000 != 0
        && let Some(ext) = le16(hdr, at)
    {
        at += 2;
        for (shift, slot) in [(12u32, 0usize), (8, 1), (4, 2), (0, 3)] {
            let rmode = (ext >> shift) & 0xF;
            if rmode & 8 == 0 {
                continue;
            }
            let mut t = mtime;
            if slot != 0 {
                match le32(hdr, at) {
                    Some(v) => {
                        t = dos_time(v);
                        at += 4;
                    }
                    None => break,
                }
            }
            if rmode & 4 != 0 {
                t += 1;
            }
            // Sub-second remainder bytes.
            at += (rmode & 3) as usize;
            match slot {
                0 => mtime = t,
                1 => ctime = t,
                2 => atime = t,
                _ => {}
            }
        }
    }
    let family = match unp_ver {
        0..=19 => Family::V15,
        20..=28 => Family::V20,
        29..=36 => Family::V29,
        v => Family::Unknown(v),
    };
    let unix = matches!(host_os, 3 | 5);
    let dir = if unp_ver < 20 {
        attr & 0x10 != 0 && !unix || (flags & 0xE0) == 0xE0
    } else {
        (flags & 0xE0) == 0xE0
    };
    let mut kind = if dir {
        EntryKind::Dir
    } else {
        EntryKind::Regular
    };
    let mode;
    let mut link_in_data = false;
    if unix {
        mode = (attr & 0o7777) as u16;
        match unix_kind(attr) {
            Some(EntryKind::Symlink) if !dir => {
                kind = EntryKind::Symlink;
                link_in_data = true;
            }
            Some(
                k @ (EntryKind::Char | EntryKind::Block | EntryKind::Fifo | EntryKind::Socket),
            ) if !dir => {
                kind = k;
            }
            _ => {}
        }
    } else {
        mode = dos_mode(attr, dir);
    }
    let crypt = (flags & 0x04 != 0).then(|| match unp_ver {
        0..=14 => Crypt::Rar13,
        15..=19 => Crypt::Rar15,
        20..=28 => Crypt::Rar20,
        _ => Crypt::Rar30 { salt },
    });
    Some(RawFile {
        name,
        kind,
        unp_size: (!unknown).then_some(unp_size),
        data_off,
        pack_size,
        split_before: flags & 0x01 != 0,
        split_after: flags & 0x02 != 0,
        solid: flags & 0x10 != 0,
        stored: method == 0x30,
        family,
        dict: 0x10000u64 << ((flags >> 5) & 7).min(6),
        mode,
        uid: None,
        gid: None,
        mtime,
        atime,
        ctime,
        hash: Hash::Crc32(crc),
        crypt,
        link: None,
        link_in_data,
    })
}

/// Decode a RAR 3.x name field with the Unicode flag: either plain UTF-8,
/// or an 8-bit name, a NUL, and a compact encoding of the UTF-16 name
/// that refers back to the 8-bit one.
fn name4_unicode(raw: &[u8]) -> String {
    let Some(nul) = raw.iter().position(|&b| b == 0) else {
        return String::from_utf8_lossy(raw).into_owned();
    };
    let (narrow, enc) = (&raw[..nul], &raw[nul + 1..]);
    let mut wide: Vec<u16> = Vec::new();
    let mut at = 0usize;
    let Some(&high) = enc.first() else {
        return String::from_utf8_lossy(narrow).into_owned();
    };
    at += 1;
    let high = (high as u16) << 8;
    let mut flags = 0u8;
    let mut flag_bits = 0u32;
    let limit = raw.len().max(1) * 2;
    while at < enc.len() && wide.len() < limit {
        if flag_bits == 0 {
            flags = enc[at];
            at += 1;
            flag_bits = 8;
            if at >= enc.len() {
                break;
            }
        }
        flag_bits -= 2;
        match (flags >> flag_bits) & 3 {
            0 => {
                wide.push(enc[at] as u16);
                at += 1;
            }
            1 => {
                wide.push(high | enc[at] as u16);
                at += 1;
            }
            2 => {
                let lo = enc[at] as u16;
                let hi = enc.get(at + 1).copied().unwrap_or(0) as u16;
                wide.push(hi << 8 | lo);
                at += 2;
            }
            _ => {
                let mut len = enc[at] as usize;
                at += 1;
                if len & 0x80 != 0 {
                    let fix = enc.get(at).copied().unwrap_or(0);
                    at += 1;
                    len = (len & 0x7F) + 2;
                    for _ in 0..len {
                        let Some(&c) = narrow.get(wide.len()) else {
                            break;
                        };
                        wide.push(high | c.wrapping_add(fix) as u16);
                    }
                } else {
                    len += 2;
                    for _ in 0..len {
                        let Some(&c) = narrow.get(wide.len()) else {
                            break;
                        };
                        wide.push(c as u16);
                    }
                }
            }
        }
    }
    String::from_utf16_lossy(&wide)
}

// ───────────────────────────── RAR 5 ─────────────────────────────

/// Byte cursor over a RAR 5 header.
struct Cur<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn vint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let byte = *self.b.get(self.at)?;
            self.at += 1;
            v |= ((byte & 0x7F) as u64).checked_shl(7 * i).unwrap_or(0);
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
}

const T5_MAIN: u64 = 1;
const T5_FILE: u64 = 2;
const T5_CRYPT: u64 = 4;
const T5_END: u64 = 5;

/// Windows FILETIME (100 ns ticks since 1601) to Unix seconds.
fn filetime(t: u64) -> u64 {
    (t / 10_000_000).saturating_sub(11_644_473_600)
}

pub(super) fn parse5(
    dev: &mut dyn BlockDevice,
    start: u64,
    password: Option<&str>,
    keys: &mut dyn FnMut(&str, &[u8; 16], u8) -> Result<Rar5Keys>,
) -> Result<Volume> {
    let mut scan = Scan {
        size: dev.total_size(),
        ra: ReadAhead::new(dev),
        dev,
    };
    let mut vol = Volume::default();
    let mut pos = start + SIG_5.len() as u64;
    let mut header_key: Option<[u8; 32]> = None;
    while vol.files.len() < MAX_ENTRIES {
        let (hdr, disk_len) = if let Some(key) = &header_key {
            let Some(iv) = scan.bytes(pos, 16)? else {
                break;
            };
            let iv: [u8; 16] = iv.as_slice().try_into().unwrap_or([0; 16]);
            let mut cipher = Cipher::aes256(key, &iv)?;
            let Some(mut first) = scan.bytes(pos + 16, 16)? else {
                break;
            };
            cipher.decrypt(&mut first)?;
            let mut c = Cur { b: &first, at: 4 };
            let Some(size) = c.vint() else {
                return Err(wrong_password());
            };
            if size > MAX_HEADER_5 {
                return Err(wrong_password());
            }
            let total = c.at + size as usize;
            let padded = total.div_ceil(16) * 16;
            let mut hdr = first;
            if padded > 16 {
                let Some(mut rest) = scan.bytes(pos + 32, padded - 16)? else {
                    return Err(wrong_password());
                };
                cipher.decrypt(&mut rest)?;
                hdr.extend_from_slice(&rest);
            }
            hdr.truncate(total);
            if le32(&hdr, 0) != Some(crate::crc::crc32(&hdr[4..])) {
                return Err(wrong_password());
            }
            (hdr, 16 + padded as u64)
        } else {
            let lead = (scan.size.saturating_sub(pos)).min(14) as usize;
            let Some(first) = scan.bytes(pos, lead)? else {
                break;
            };
            let mut c = Cur { b: &first, at: 4 };
            let Some(size) = c.vint() else {
                break;
            };
            if size == 0 || size > MAX_HEADER_5 {
                break;
            }
            let total = c.at + size as usize;
            let Some(hdr) = scan.bytes(pos, total)? else {
                break;
            };
            (hdr, total as u64)
        };
        let mut c = Cur { b: &hdr, at: 4 };
        let _size = c.vint();
        let (Some(kind), Some(flags)) = (c.vint(), c.vint()) else {
            break;
        };
        let extra_size = if flags & 0x01 != 0 {
            match c.vint() {
                Some(v) => v,
                None => break,
            }
        } else {
            0
        };
        let data_size = if flags & 0x02 != 0 {
            match c.vint() {
                Some(v) => v,
                None => break,
            }
        } else {
            0
        };
        let data_off = pos + disk_len;
        let Some(extra_at) = (hdr.len() as u64).checked_sub(extra_size) else {
            break;
        };
        if (extra_at as usize) < c.at {
            break;
        }
        let body = Cur {
            b: &hdr[..extra_at as usize],
            at: c.at,
        };
        let extra = &hdr[extra_at as usize..];
        match kind {
            T5_MAIN => {
                let mut b = body;
                let aflags = b.vint().unwrap_or(0);
                vol.is_volume = aflags & 0x01 != 0;
                vol.solid = aflags & 0x04 != 0;
                vol.new_numbering = true;
                if aflags & 0x02 != 0 {
                    vol.number = b.vint();
                } else {
                    vol.number = Some(0);
                }
                vol.first_volume = vol.number == Some(0);
            }
            T5_FILE => {
                if let Some(f) = file5(body, extra, flags, data_off, data_size) {
                    vol.files.push(f);
                }
            }
            T5_CRYPT => {
                let mut b = body;
                let (Some(version), Some(cflags), Some(lg2)) = (b.vint(), b.vint(), b.u8()) else {
                    break;
                };
                if version != 0 {
                    return Err(Error::Unsupported(format!(
                        "rar: header encryption version {version}"
                    )));
                }
                let Some(salt) = b.take(16) else {
                    break;
                };
                let salt: [u8; 16] = salt.try_into().unwrap_or([0; 16]);
                vol.headers_encrypted = true;
                let Some(pw) = password else {
                    return Err(needs_password());
                };
                let k = keys(pw, &salt, lg2)?;
                if cflags & 0x01 != 0
                    && let Some(field) = b.take(12)
                {
                    let field: [u8; 12] = field.try_into().unwrap_or([0; 12]);
                    if crypt::rar5_check_field_valid(&field) && field[..8] != k.check {
                        return Err(wrong_password());
                    }
                }
                header_key = Some(k.key);
            }
            T5_END => {
                let mut b = body;
                vol.more_volumes = b.vint().unwrap_or(0) & 0x01 != 0;
                break;
            }
            _ => {}
        }
        let Some(next) = data_off.checked_add(data_size) else {
            break;
        };
        if next > scan.size {
            break;
        }
        pos = next;
    }
    Ok(vol)
}

fn file5(
    mut b: Cur<'_>,
    extra: &[u8],
    hflags: u64,
    data_off: u64,
    data_size: u64,
) -> Option<RawFile> {
    let fflags = b.vint()?;
    let unp_size = b.vint()?;
    let attr = b.vint()?;
    let mut mtime = 0u64;
    if fflags & 0x02 != 0 {
        mtime = b.u32()? as u64;
    }
    let mut hash = Hash::None;
    if fflags & 0x04 != 0 {
        hash = Hash::Crc32(b.u32()?);
    }
    let comp = b.vint()?;
    let host_os = b.vint()?;
    let name_len = b.vint()?;
    let name = b.take(usize::try_from(name_len).ok()?)?;
    let name = String::from_utf8_lossy(name).into_owned();

    let version = comp & 0x3F;
    let method = (comp >> 7) & 7;
    let (family, dict) = match version {
        0 => (
            Family::V50 { wide: false },
            0x2_0000u64 << ((comp >> 10) & 0xF),
        ),
        1 => {
            let base = 0x2_0000u64 << ((comp >> 10) & 0x1F).min(30);
            let dict = base + base / 32 * ((comp >> 15) & 0x1F);
            // The compatibility bit marks RAR 5 coding under a RAR 7 header.
            (
                Family::V50 {
                    wide: comp & 0x10_0000 == 0,
                },
                dict,
            )
        }
        v => (Family::Unknown(v as u8), 0),
    };

    let dir = fflags & 0x01 != 0;
    let mut kind = if dir {
        EntryKind::Dir
    } else {
        EntryKind::Regular
    };
    let mode = if host_os == 1 {
        if let Some(k @ (EntryKind::Char | EntryKind::Block | EntryKind::Fifo | EntryKind::Socket)) =
            unix_kind(attr as u32)
            && !dir
        {
            kind = k;
        }
        (attr & 0o7777) as u16
    } else {
        dos_mode(attr as u32, dir)
    };

    let mut f = RawFile {
        name,
        kind,
        unp_size: (fflags & 0x08 == 0).then_some(unp_size),
        data_off,
        pack_size: data_size,
        split_before: hflags & 0x08 != 0,
        split_after: hflags & 0x10 != 0,
        solid: comp & 0x40 != 0,
        stored: method == 0,
        family,
        dict,
        mode,
        uid: None,
        gid: None,
        mtime,
        atime: 0,
        ctime: 0,
        hash,
        crypt: None,
        link: None,
        link_in_data: false,
    };

    let mut e = Cur { b: extra, at: 0 };
    while e.at < extra.len() {
        let Some(size) = e.vint() else {
            break;
        };
        let Some(rec) = usize::try_from(size).ok().and_then(|n| e.take(n)) else {
            break;
        };
        let mut r = Cur { b: rec, at: 0 };
        let Some(kind) = r.vint() else {
            continue;
        };
        match kind {
            1 => {
                let (Some(version), Some(cflags), Some(lg2)) = (r.vint(), r.vint(), r.u8()) else {
                    continue;
                };
                let (Some(salt), Some(iv)) = (r.take(16), r.take(16)) else {
                    continue;
                };
                let mut check = None;
                if cflags & 0x01 != 0
                    && let Some(field) = r.take(12)
                {
                    let field: [u8; 12] = field.try_into().unwrap_or([0; 12]);
                    if crypt::rar5_check_field_valid(&field) {
                        check = Some(<[u8; 8]>::try_from(&field[..8]).unwrap_or([0; 8]));
                    }
                }
                f.crypt = Some(Crypt::Rar50 {
                    salt: salt.try_into().unwrap_or([0; 16]),
                    iv: iv.try_into().unwrap_or([0; 16]),
                    // An unknown cipher version is refused at read time.
                    lg2: if version == 0 { lg2 } else { u8::MAX },
                    check,
                    tweak: cflags & 0x02 != 0,
                });
            }
            2 => {
                if r.vint() == Some(0)
                    && let Some(d) = r.take(32)
                {
                    f.hash = Hash::Blake2sp(d.try_into().unwrap_or([0; 32]));
                }
            }
            3 => {
                let Some(tf) = r.vint() else {
                    continue;
                };
                let unix = tf & 0x01 != 0;
                let read = |r: &mut Cur<'_>| -> Option<u64> {
                    if unix {
                        r.u32().map(|v| v as u64)
                    } else {
                        r.u64().map(filetime)
                    }
                };
                if tf & 0x02 != 0
                    && let Some(t) = read(&mut r)
                {
                    f.mtime = t;
                }
                if tf & 0x04 != 0
                    && let Some(t) = read(&mut r)
                {
                    f.ctime = t;
                }
                if tf & 0x08 != 0
                    && let Some(t) = read(&mut r)
                {
                    f.atime = t;
                }
            }
            5 => {
                let (Some(rtype), Some(_rflags), Some(len)) = (r.vint(), r.vint(), r.vint()) else {
                    continue;
                };
                let Some(target) = usize::try_from(len).ok().and_then(|n| r.take(n)) else {
                    continue;
                };
                let target = String::from_utf8_lossy(target).into_owned();
                match rtype {
                    1 => {
                        f.kind = EntryKind::Symlink;
                        f.link = Some((LinkKind::Symlink, target));
                    }
                    2 | 3 => {
                        f.kind = EntryKind::Symlink;
                        f.link = Some((LinkKind::Symlink, target.replace('\\', "/")));
                    }
                    4 => {
                        f.kind = EntryKind::HardLink;
                        f.link = Some((LinkKind::HardLink, target));
                    }
                    5 => f.link = Some((LinkKind::Copy, target)),
                    _ => {}
                }
            }
            6 => {
                let Some(of) = r.vint() else {
                    continue;
                };
                let mut ok = true;
                for bit in [0x01, 0x02] {
                    if of & bit != 0 {
                        ok = ok
                            && r.vint()
                                .and_then(|n| usize::try_from(n).ok())
                                .and_then(|n| r.take(n))
                                .is_some();
                    }
                }
                if ok && of & 0x04 != 0 {
                    f.uid = r.vint().map(|v| v as u32);
                }
                if ok && of & 0x08 != 0 {
                    f.gid = r.vint().map(|v| v as u32);
                }
            }
            _ => {}
        }
    }
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_time_converts() {
        // 2001-02-03 04:05:06
        let t = ((2001 - 1980) << 25) | (2 << 21) | (3 << 16) | (4 << 11) | (5 << 5) | 3;
        assert_eq!(dos_time(t), 981_173_106);
    }

    #[test]
    fn unicode_name_plain_utf8() {
        assert_eq!(name4_unicode("héllo".as_bytes()), "héllo");
    }

    #[test]
    fn unicode_name_encoded() {
        // Narrow "ab?", then: high byte 0x04, flags 0b11_01_00_00:
        // copy 2 narrow chars, then one char with the high byte.
        let raw = [b'a', b'b', b'?', 0, 0x04, 0b1101_0000, 0x00, 0x16];
        assert_eq!(name4_unicode(&raw), "ab\u{0416}");
    }
}
