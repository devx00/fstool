//! The post-processing filters of RAR 3.x and RAR 5.
//!
//! RAR 3.x ships its filters as bytecode for a small virtual machine, but
//! every archiver release only ever emitted the same handful of programs,
//! so they are recognised by length and CRC-32 and run natively. RAR 5
//! names its four filters directly.

#![allow(clippy::collapsible_if)]

/// The standard RAR 3.x filter programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Std3 {
    E8,
    E8E9,
    Itanium,
    Delta,
    Rgb,
    Audio,
    Upcase,
}

impl Std3 {
    /// Identify a bytecode program by its length and CRC-32.
    pub(super) fn identify(code: &[u8]) -> Option<Self> {
        Some(match (code.len(), crate::crc::crc32(code)) {
            (53, 0xad57_6887) => Self::E8,
            (57, 0x3cd7_e57e) => Self::E8E9,
            (120, 0x3769_893f) => Self::Itanium,
            (29, 0x0e06_077d) => Self::Delta,
            (149, 0x1c2c_5dc8) => Self::Rgb,
            (216, 0xbc85_e701) => Self::Audio,
            (40, 0x46b9_c560) => Self::Upcase,
            _ => return None,
        })
    }
}

const X86_FILE_SIZE: u32 = 0x100_0000;

/// Undo the x86 CALL (and optionally JMP) address transform. `file_off`
/// is the block's offset in the file; RAR 5 wraps positions at 16 MiB.
pub(super) fn x86(data: &mut [u8], file_off: u32, e9: bool, wrap: bool) {
    let n = data.len();
    if n < 5 {
        return;
    }
    let mut i = 0usize;
    while i + 4 < n {
        let op = data[i];
        i += 1;
        if op == 0xE8 || (e9 && op == 0xE9) {
            let mut off = (i as u32).wrapping_add(file_off);
            if wrap {
                off %= X86_FILE_SIZE;
            }
            let addr = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            let new = if addr & 0x8000_0000 != 0 {
                if addr.wrapping_add(off) & 0x8000_0000 == 0 {
                    Some(addr.wrapping_add(X86_FILE_SIZE))
                } else {
                    None
                }
            } else if addr < X86_FILE_SIZE {
                Some(addr.wrapping_sub(off))
            } else {
                None
            };
            if let Some(v) = new {
                data[i..i + 4].copy_from_slice(&v.to_le_bytes());
            }
            i += 4;
        }
    }
}

/// Undo the ARM BL address transform (RAR 5).
pub(super) fn arm(data: &mut [u8], file_off: u32) {
    let mut i = 0usize;
    while i + 3 < data.len() {
        if data[i + 3] == 0xEB {
            let off = data[i] as u32 | (data[i + 1] as u32) << 8 | (data[i + 2] as u32) << 16;
            let off = off.wrapping_sub(file_off.wrapping_add(i as u32) / 4);
            data[i] = off as u8;
            data[i + 1] = (off >> 8) as u8;
            data[i + 2] = (off >> 16) as u8;
        }
        i += 4;
    }
}

/// Undo the Itanium branch-address transform (RAR 3.x).
pub(super) fn itanium(data: &mut [u8], file_off: u32) {
    const MASKS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
    let n = data.len();
    if n < 21 {
        return;
    }
    let mut unit = file_off >> 4;
    let mut pos = 0usize;
    while pos < n - 21 {
        let kind = (data[pos] & 0x1F) as i32 - 0x10;
        if kind >= 0 {
            let mask = MASKS[kind as usize];
            for slot in 0..3usize {
                if mask & (1 << slot) == 0 {
                    continue;
                }
                let start = slot * 41 + 5;
                if bits_at(&data[pos..], start + 37, 4) == 5 {
                    let addr = bits_at(&data[pos..], start + 13, 20);
                    let fixed = addr.wrapping_sub(unit) & 0xF_FFFF;
                    set_bits_at(&mut data[pos..], fixed, start + 13, 20);
                }
            }
        }
        pos += 16;
        unit = unit.wrapping_add(1);
    }
}

fn bits_at(data: &[u8], bit: usize, count: u32) -> u32 {
    let at = bit / 8;
    let mut v = 0u32;
    for k in 0..4 {
        v |= (data.get(at + k).copied().unwrap_or(0) as u32) << (8 * k);
    }
    (v >> (bit & 7)) & (u32::MAX >> (32 - count))
}

fn set_bits_at(data: &mut [u8], value: u32, bit: usize, count: u32) {
    let at = bit / 8;
    let shift = bit & 7;
    let mut keep = !((u32::MAX >> (32 - count)) << shift);
    let mut v = value << shift;
    for k in 0..4 {
        if let Some(b) = data.get_mut(at + k) {
            *b = (*b & keep as u8) | v as u8;
        }
        keep = (keep >> 8) | 0xFF00_0000;
        v >>= 8;
    }
}

/// Undo the byte-delta transform: `channels` interleaved streams, each
/// stored as differences.
pub(super) fn delta(src: &[u8], channels: usize) -> Vec<u8> {
    let n = src.len();
    let mut dst = vec![0u8; n];
    if channels == 0 {
        return dst;
    }
    let mut from = src.iter();
    for c in 0..channels {
        let mut prev = 0u8;
        let mut i = c;
        while i < n {
            prev = prev.wrapping_sub(from.next().copied().unwrap_or(0));
            dst[i] = prev;
            i += channels;
        }
    }
    dst
}

/// Undo the 24-bit bitmap transform (RAR 3.x): a Paeth-style predictor per
/// colour plane over rows `stride` bytes wide, then green added back to
/// the other two planes starting at `pos_r`.
pub(super) fn rgb(src: &[u8], stride: usize, pos_r: usize) -> Vec<u8> {
    let n = src.len();
    let mut dst = vec![0u8; n];
    let mut from = src.iter();
    for c in 0..3usize {
        let mut prev = 0u32;
        let mut i = c;
        while i < n {
            let mut predicted = prev;
            // The byte above sits `stride - 3` back; it and its left
            // neighbour must both exist.
            if stride >= 3 && i + 3 >= stride + 3 && i >= stride {
                let up = dst[i + 3 - stride] as u32;
                let up_left = dst[i - stride] as u32;
                let guess = prev as i32 + up as i32 - up_left as i32;
                let pa = (guess - prev as i32).abs();
                let pb = (guess - up as i32).abs();
                let pc = (guess - up_left as i32).abs();
                predicted = if pa <= pb && pa <= pc {
                    prev
                } else if pb <= pc {
                    up
                } else {
                    up_left
                };
            }
            prev = predicted.wrapping_sub(from.next().copied().unwrap_or(0) as u32) & 0xFF;
            dst[i] = prev as u8;
            i += 3;
        }
    }
    let mut i = pos_r;
    while i + 2 < n {
        let g = dst[i + 1];
        dst[i] = dst[i].wrapping_add(g);
        dst[i + 2] = dst[i + 2].wrapping_add(g);
        i += 3;
    }
    dst
}

/// Undo the audio transform (RAR 3.x): per channel, an adaptive
/// three-tap linear predictor whose errors were stored.
pub(super) fn audio(src: &[u8], channels: usize) -> Vec<u8> {
    let n = src.len();
    let mut dst = vec![0u8; n];
    if channels == 0 {
        return dst;
    }
    let mut from = src.iter();
    for c in 0..channels {
        let mut prev = 0i32;
        let mut prev_delta = 0i32;
        let mut d = [0i32; 3];
        let mut k = [0i32; 3];
        let mut err = [0u32; 7];
        let mut i = c;
        let mut count = 0u32;
        while i < n {
            d[2] = d[1];
            d[1] = prev_delta - d[0];
            d[0] = prev_delta;
            let sum = 8 * prev + k[0] * d[0] + k[1] * d[1] + k[2] * d[2];
            let predicted = (sum >> 3) & 0xFF;
            let coded = from.next().copied().unwrap_or(0);
            let value = (predicted - coded as i32) & 0xFF;
            dst[i] = value as u8;
            prev_delta = (value - prev) as i8 as i32;
            prev = value;
            let e = (coded as i8 as i32) << 3;
            let terms = [
                e,
                e - d[0],
                e + d[0],
                e - d[1],
                e + d[1],
                e - d[2],
                e + d[2],
            ];
            for (acc, t) in err.iter_mut().zip(terms) {
                *acc = acc.wrapping_add(t.unsigned_abs());
            }
            if count & 0x1F == 0 {
                let mut best = 0usize;
                for (j, &v) in err.iter().enumerate().skip(1) {
                    if v < err[best] {
                        best = j;
                    }
                }
                err = [0; 7];
                if best > 0 {
                    let w = &mut k[(best - 1) / 2];
                    if best % 2 == 1 {
                        if *w >= -16 {
                            *w -= 1;
                        }
                    } else if *w < 16 {
                        *w += 1;
                    }
                }
            }
            count += 1;
            i += channels;
        }
    }
    dst
}

/// Undo the upper-case escape transform of early RAR 3.0 builds: byte 2
/// marks the next letter as upper case.
pub(super) fn upcase(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(src.len());
    let mut i = 0usize;
    while i < src.len() {
        let mut b = src[i];
        i += 1;
        if b == 2 {
            if let Some(&next) = src.get(i) {
                i += 1;
                b = if next != 2 {
                    next.wrapping_sub(32)
                } else {
                    next
                };
            }
        }
        dst.push(b);
    }
    dst
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_interleaves_channels() {
        // Two channels: 10,11,12 and 5,5,5 stored as negated differences.
        let src = [246u8, 255, 255, 251, 0, 0];
        assert_eq!(delta(&src, 2), [10, 5, 11, 5, 12, 5]);
    }

    #[test]
    fn x86_round_trip_shape() {
        // A CALL at file offset 0 whose absolute target 0x20 becomes
        // relative again: 0x20 - 1.
        let mut d = [0xE8, 0x20, 0, 0, 0, 0x90, 0x90];
        x86(&mut d, 0, false, true);
        assert_eq!(&d[1..5], &0x1Fu32.to_le_bytes());
    }

    #[test]
    fn arm_rewrites_bl_only() {
        let mut d = [0x10, 0, 0, 0xEB, 1, 2, 3, 0xEA, 0x10, 0, 0, 0xEB];
        arm(&mut d, 0);
        assert_eq!(d, [0x10, 0, 0, 0xEB, 1, 2, 3, 0xEA, 0x0E, 0, 0, 0xEB]);
    }
}
