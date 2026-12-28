//! Apply Zucchini patches (Chromium `components/zucchini`, AOSP
//! `external/zucchini`) whose elements are raw (`NoOp`) data.
//!
//! ```text
//! "Zucc" | major u16 | minor u16 | old size | old crc32 | new size | new crc32
//! element count u32, then per element:
//!   old offset | old length | new offset | new length | exe type | version u16
//!   equivalences: src-skip, dst-skip and copy-count varint buffers
//!   extra data buffer
//!   raw delta: skip varint buffer, diff byte buffer
//!   reference delta buffer, pool count u32, (pool tag u8, targets buffer)*
//! ```
//!
//! Each buffer is a `u32` length followed by its bytes. An element copies
//! the listed equivalences from the old image, fills the gaps from the extra
//! data and adds the raw deltas.
//!
//! Elements of an executable type (`Px86`, `Px64`, `Ex86`, `Ex64`, `EA32`,
//! `EA64`, `DEX `) additionally rewrite the references a disassembler finds
//! in both images. That needs Zucchini's full per-architecture reference
//! finders; such elements are reported as `Unsupported`.

use crate::{Error, Result};

const HEADER: usize = 24;
const ELEMENT_HEADER: usize = 22;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("zucchini: {reason}"))
}

/// CRC-32 (IEEE, reflected), as used by zlib and Zucchini.
pub(super) fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    !data.iter().fold(!0u32, |crc, &b| {
        table[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8)
    })
}

struct Source<'a> {
    buf: &'a [u8],
}

impl<'a> Source<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.buf.len() {
            return Err(invalid("truncated patch"));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A length-prefixed sub-buffer.
    fn buffer(&mut self) -> Result<Source<'a>> {
        let len = self.u32()? as usize;
        Ok(Source {
            buf: self.take(len)?,
        })
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// LEB128-style unsigned varint of at most 32 bits.
    fn var_u32(&mut self) -> Result<u32> {
        let mut value = 0u32;
        for shift in (0..35).step_by(7) {
            let b = self.take(1)?[0];
            value |= u32::from(b & 0x7f)
                .checked_shl(shift)
                .ok_or_else(|| invalid("varint too long"))?;
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid("varint too long"))
    }

    /// Signed varint: the low bit selects `!(v >> 1)` over `v >> 1`.
    fn var_i32(&mut self) -> Result<i32> {
        let v = self.var_u32()?;
        Ok(if v & 1 != 0 {
            !(v >> 1) as i32
        } else {
            (v >> 1) as i32
        })
    }
}

#[derive(Clone, Copy)]
struct Equivalence {
    src: usize,
    dst: usize,
    len: usize,
}

/// Decode and validate the equivalences of one element.
fn equivalences(
    mut src_skip: Source<'_>,
    mut dst_skip: Source<'_>,
    mut copy_count: Source<'_>,
    old_len: usize,
    new_len: usize,
) -> Result<Vec<Equivalence>> {
    let mut out = Vec::new();
    let (mut prev_src, mut prev_dst) = (0i64, 0u64);
    while !src_skip.is_empty() && !dst_skip.is_empty() && !copy_count.is_empty() {
        let len = u64::from(copy_count.var_u32()?);
        let src = prev_src + i64::from(src_skip.var_i32()?);
        let dst = prev_dst + u64::from(dst_skip.var_u32()?);
        let src = u64::try_from(src).map_err(|_| invalid("equivalence before the old image"))?;
        if src + len > old_len as u64 || dst + len > new_len as u64 {
            return Err(invalid("equivalence out of range"));
        }
        prev_src = (src + len) as i64;
        prev_dst = dst + len;
        out.push(Equivalence {
            src: src as usize,
            dst: dst as usize,
            len: len as usize,
        });
    }
    if !src_skip.is_empty() || !dst_skip.is_empty() || !copy_count.is_empty() {
        return Err(invalid("trailing equivalence data"));
    }
    Ok(out)
}

fn apply_element(old: &[u8], new: &mut [u8], src: &mut Source<'_>) -> Result<()> {
    let (src_skip, dst_skip, copy_count) = (src.buffer()?, src.buffer()?, src.buffer()?);
    let eqs = equivalences(src_skip, dst_skip, copy_count, old.len(), new.len())?;
    let mut extra = src.buffer()?;
    // Equivalences in target order; the gaps come from the extra data.
    let mut pos = 0usize;
    for e in &eqs {
        // `dst` only grows (unsigned skips), so the gap is well-formed.
        let gap = e.dst - pos;
        new[pos..e.dst].copy_from_slice(extra.take(gap)?);
        new[e.dst..e.dst + e.len].copy_from_slice(&old[e.src..e.src + e.len]);
        pos = e.dst + e.len;
    }
    let tail = new.len() - pos;
    new[pos..].copy_from_slice(extra.take(tail)?);
    if !extra.is_empty() {
        return Err(invalid("trailing extra data"));
    }

    // Raw deltas address bytes by their position among the copied bytes.
    let (mut skip, mut diff) = (src.buffer()?, src.buffer()?);
    let mut eq = eqs.iter();
    let mut cur = eq.next();
    let (mut base, mut compensation) = (0u64, 0u64);
    while !skip.is_empty() && !diff.is_empty() {
        let copy_offset = u64::from(skip.var_u32()?) + compensation;
        let delta = diff.take(1)?[0];
        if delta == 0 {
            return Err(invalid("zero raw delta"));
        }
        compensation = copy_offset + 1;
        while let Some(e) = cur
            && base + e.len as u64 <= copy_offset
        {
            base += e.len as u64;
            cur = eq.next();
        }
        let e = cur.ok_or_else(|| invalid("raw delta past the equivalences"))?;
        let at = e.dst + (copy_offset - base) as usize;
        new[at] = new[at].wrapping_add(delta);
    }
    if !skip.is_empty() || !diff.is_empty() {
        return Err(invalid("trailing raw delta"));
    }

    // Reference deltas and extra targets only exist for executable types.
    let _reference_delta = src.buffer()?;
    let pools = src.u32()?;
    for _ in 0..pools {
        src.take(1)?;
        src.buffer()?;
    }
    Ok(())
}

/// Apply `patch` to `old`; the result may not exceed `max_new` bytes.
pub(super) fn apply(old: &[u8], patch: &[u8], max_new: usize) -> Result<Vec<u8>> {
    let mut src = Source { buf: patch };
    let h = src.take(HEADER)?;
    if &h[..4] != b"Zucc" {
        return Err(invalid("bad magic"));
    }
    let word = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let (old_size, old_crc, new_size, new_crc) = (word(8), word(12), word(16), word(20));
    if old.len() != old_size as usize || crc32(old) != old_crc {
        return Err(invalid("patch does not apply to this source"));
    }
    let new_size = new_size as usize;
    if new_size > max_new {
        return Err(invalid("output exceeds its bound"));
    }
    let mut new = vec![0u8; new_size];
    let count = src.u32()?;
    let mut expect = 0usize;
    for _ in 0..count {
        let e = src.take(ELEMENT_HEADER)?;
        let word = |i: usize| u32::from_le_bytes([e[i], e[i + 1], e[i + 2], e[i + 3]]) as usize;
        let (old_off, old_len, new_off, new_len) = (word(0), word(4), word(8), word(12));
        let exe = &e[16..20];
        if exe != b"NoOp" {
            return Err(Error::Unsupported(format!(
                "zucchini: element of executable type {:?} needs reference rewriting",
                String::from_utf8_lossy(exe)
            )));
        }
        if old_len == 0 || new_len == 0 || new_off != expect {
            return Err(invalid("bad element layout"));
        }
        let old_part = old_off
            .checked_add(old_len)
            .and_then(|end| old.get(old_off..end))
            .ok_or_else(|| invalid("element outside the old image"))?;
        let new_part = new_off
            .checked_add(new_len)
            .and_then(|end| new.get_mut(new_off..end))
            .ok_or_else(|| invalid("element outside the new image"))?;
        apply_element(old_part, new_part, &mut src)?;
        expect = new_off + new_len;
    }
    if expect != new_size || !src.is_empty() {
        return Err(invalid("elements do not cover the new image"));
    }
    if crc32(&new) != new_crc {
        return Err(invalid("patched data fails its checksum"));
    }
    Ok(new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn varints_decode() {
        let mut s = Source {
            buf: &[0xac, 0x02, 0x03, 0x04, 0xff, 0xff, 0xff, 0xff, 0x0f],
        };
        assert_eq!(s.var_u32().unwrap(), 300);
        assert_eq!(s.var_i32().unwrap(), -2);
        assert_eq!(s.var_i32().unwrap(), 2);
        assert_eq!(s.var_u32().unwrap(), u32::MAX);
        assert!(s.var_u32().is_err());
        let mut s = Source {
            buf: &[0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
        };
        assert!(s.var_u32().is_err());
    }
}
