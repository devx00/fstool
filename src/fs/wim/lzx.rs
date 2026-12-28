//! LZX as used for WIM chunks.
//!
//! Differences from the cabinet profile (which is what `compcol` decodes):
//! every chunk is an independent stream with no frame headers, the window
//! is the chunk size (32 KiB to 2 MiB), a block's size is either a 1-bit
//! "32768" marker or an explicit 16- or 24-bit value, and the x86 call
//! translation always runs with a fixed file size of 12 000 000.

use super::huff::{BitReader, CodecResult, Huff, lz_copy};

const NUM_CHARS: usize = 256;
const NUM_LEN_SYMS: usize = 249;
const PRE_SYMS: usize = 20;
const ALIGNED_SYMS: usize = 8;
const MAX_SLOTS: usize = 50;
const E8_FILE_SIZE: i32 = 12_000_000;

pub(super) const MAX_CHUNK: u32 = 1 << 21;

fn extra_bits(slot: usize) -> u32 {
    if slot < 4 {
        0
    } else {
        ((slot / 2) as u32 - 1).min(17)
    }
}

/// Read `lens.len()` codeword lengths, coded as deltas against the previous
/// block's lengths through a 20-symbol pre-code.
fn read_lens(br: &mut BitReader<'_>, lens: &mut [u8]) -> CodecResult<()> {
    let mut pre_lens = [0u8; PRE_SYMS];
    for l in &mut pre_lens {
        *l = br.bits(4) as u8;
    }
    let mut pre = Huff::new();
    pre.build(&pre_lens, false)?;
    let n = lens.len();
    let mut i = 0;
    while i < n {
        let sym = br.sym(&pre)?;
        let (run, value) = match sym {
            0..=16 => (1, (lens[i] + 17 - sym as u8) % 17),
            17 => (4 + br.bits(4) as usize, 0),
            18 => (20 + br.bits(5) as usize, 0),
            _ => {
                let run = 4 + br.bits(1) as usize;
                let sym = br.sym(&pre)?;
                if sym > 17 {
                    return Err("invalid LZX pre-code run");
                }
                (run, (lens[i] + 17 - sym as u8) % 17)
            }
        };
        let end = (i + run).min(n);
        lens[i..end].fill(value);
        i = end;
    }
    Ok(())
}

/// Decompress one chunk into `out`. `chunk_size` is the chunk size of the
/// resource, which fixes the window and so the alphabet; `out` is at most
/// that long.
pub(super) fn decompress(input: &[u8], out: &mut [u8], chunk_size: u32) -> CodecResult<()> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK || out.len() > chunk_size as usize {
        return Err("LZX chunk size out of range");
    }
    let order = chunk_size.next_power_of_two().trailing_zeros().max(15);
    let window = 1u32 << order;
    // Slot bases before the "- 2" that turns a formatted offset into a
    // real one; slots 0..=2 stand for the three recent offsets.
    let mut base = [0u32; MAX_SLOTS + 1];
    for s in 0..MAX_SLOTS {
        base[s + 1] = base[s] + (1 << extra_bits(s));
    }
    let num_slots = base[..MAX_SLOTS].iter().filter(|&&b| b < window).count();
    let num_main = NUM_CHARS + num_slots * 8;

    let mut main_lens = vec![0u8; num_main];
    let mut len_lens = [0u8; NUM_LEN_SYMS];
    let (mut main, mut lcode, mut aligned) = (Huff::new(), Huff::new(), Huff::new());
    let mut recent = [1u32; 3];
    let mut br = BitReader::new(input);
    let mut pos = 0;
    while pos < out.len() {
        let block_type = br.bits(3);
        let block_size = if br.bits(1) == 1 {
            32768
        } else {
            let mut s = br.bits(16);
            if order >= 16 {
                s = s << 8 | br.bits(8);
            }
            s as usize
        };
        if block_size == 0 || block_size > out.len() - pos {
            return Err("LZX block size out of range");
        }
        let end = pos + block_size;
        match block_type {
            1 | 2 => {
                let use_aligned = block_type == 2;
                if use_aligned {
                    let mut al = [0u8; ALIGNED_SYMS];
                    for l in &mut al {
                        *l = br.bits(3) as u8;
                    }
                    aligned.build(&al, false)?;
                }
                let (chars, slots) = main_lens.split_at_mut(NUM_CHARS);
                read_lens(&mut br, chars)?;
                read_lens(&mut br, slots)?;
                main.build(&main_lens, false)?;
                read_lens(&mut br, &mut len_lens)?;
                lcode.build(&len_lens, false)?;
                while pos < end {
                    let sym = usize::from(br.sym(&main)?);
                    if sym < NUM_CHARS {
                        out[pos] = sym as u8;
                        pos += 1;
                        continue;
                    }
                    let m = sym - NUM_CHARS;
                    let slot = m >> 3;
                    let mut len = m & 7;
                    if len == 7 {
                        len += usize::from(br.sym(&lcode)?);
                    }
                    len += 2;
                    let offset = if slot < 3 {
                        recent.swap(0, slot);
                        recent[0]
                    } else {
                        let eb = extra_bits(slot);
                        let formatted = if use_aligned && eb >= 3 {
                            let hi = br.bits(eb - 3) << 3;
                            hi | u32::from(br.sym(&aligned)?)
                        } else {
                            br.bits(eb)
                        };
                        let b = *base.get(slot).ok_or("invalid LZX offset slot")?;
                        let offset = b + formatted - 2;
                        recent = [offset, recent[0], recent[1]];
                        offset
                    };
                    if len > end - pos {
                        return Err("LZX match crosses its block");
                    }
                    lz_copy(out, &mut pos, offset as usize, len)?;
                }
            }
            3 => {
                br.align();
                for r in &mut recent {
                    let b = br.raw(4)?;
                    *r = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    if *r == 0 {
                        return Err("zero LZX recent offset");
                    }
                }
                out[pos..end].copy_from_slice(br.raw(block_size)?);
                pos = end;
                if block_size & 1 == 1 && pos < out.len() {
                    br.raw(1)?;
                }
            }
            _ => return Err("invalid LZX block type"),
        }
    }
    undo_e8(out);
    Ok(())
}

/// Turn the absolute targets of x86 `call` instructions back into the
/// relative ones the compressor replaced.
fn undo_e8(data: &mut [u8]) {
    let Some(end) = data.len().checked_sub(10) else {
        return;
    };
    let mut i = 0;
    while i < end {
        if data[i] != 0xe8 {
            i += 1;
            continue;
        }
        let abs = i32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
        let at = i as i32;
        let rel = if abs >= 0 {
            (abs < E8_FILE_SIZE).then(|| abs - at)
        } else {
            (abs >= -at).then(|| abs + E8_FILE_SIZE)
        };
        if let Some(rel) = rel {
            data[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
        }
        i += 5;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Header of an uncompressed block for a 32 KiB window: type 3, an
    /// explicit 16-bit size, padding to the next 16-bit unit, then the
    /// three recent offsets.
    fn uncompressed_block(data: &[u8]) -> Vec<u8> {
        let bits = (0b011u32 << 29) | ((data.len() as u32) << 12);
        let mut out = Vec::new();
        out.extend_from_slice(&((bits >> 16) as u16).to_le_bytes());
        out.extend_from_slice(&(bits as u16).to_le_bytes());
        for _ in 0..3 {
            out.extend_from_slice(&1u32.to_le_bytes());
        }
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    // wimlib never writes uncompressed blocks, so this vector is built by
    // hand from the format description.
    #[test]
    fn uncompressed_blocks() {
        let mut input = uncompressed_block(b"hello");
        input.extend_from_slice(&uncompressed_block(b"wim!"));
        let mut out = [0u8; 9];
        decompress(&input, &mut out, 32768).unwrap();
        assert_eq!(&out, b"hellowim!");
        // Truncated data, a zero recent offset and a wrong size are errors.
        assert!(decompress(&input[..input.len() - 2], &mut out, 32768).is_err());
        let mut bad = input.clone();
        bad[4..8].fill(0);
        assert!(decompress(&bad, &mut out, 32768).is_err());
        assert!(decompress(&input, &mut [0u8; 4], 32768).is_err());
    }

    #[test]
    fn e8_translation() {
        // call at 2 with absolute target 0x100 becomes relative 0xfe; a
        // negative absolute value wraps by the fixed file size.
        let mut d = vec![
            0x90, 0x90, 0xe8, 0x00, 0x01, 0, 0, 0xe8, 0xfd, 0xff, 0xff, 0xff,
        ];
        d.resize(40, 0x90);
        undo_e8(&mut d);
        assert_eq!(d[3..7], 0xfeu32.to_le_bytes());
        assert_eq!(d[8..12], (12_000_000u32 - 3).to_le_bytes());
        // The last ten bytes are never translated.
        let mut d = vec![0x90; 20];
        d[12] = 0xe8;
        d[13] = 1;
        let before = d.clone();
        undo_e8(&mut d);
        assert_eq!(d, before);
    }
}
