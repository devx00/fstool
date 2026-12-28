//! Apply bsdiff patches: the classic `BSDIFF40` container (three bzip2
//! streams) and Android's `BSDF2`, whose header names a compressor (none,
//! bzip2 or brotli) for each of the control, diff and extra streams.
//!
//! ```text
//! magic[8] | ctrl_len | diff_len | new_size      (sign-magnitude LE i64)
//! ctrl stream: (add_len, copy_len, seek) triples | diff stream | extra stream
//! ```

use crate::compression::{self, Algo};
use crate::{Error, Result};
use std::io::Read;

const HEADER: usize = 32;
/// Control triples that neither add nor copy are legal but pointless; a
/// stream of them longer than this is treated as a decompression bomb.
const MAX_IDLE_TRIPLES: u32 = 1 << 16;
/// Bytes added or copied per step.
const CHUNK: usize = 64 * 1024;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("bsdiff: {reason}"))
}

/// bsdiff's integer encoding: 63-bit magnitude, sign in the top bit.
fn offtin(b: &[u8]) -> i64 {
    let mut w = [0; 8];
    w.copy_from_slice(&b[..8]);
    let v = u64::from_le_bytes(w);
    let mag = (v & (u64::MAX >> 1)) as i64;
    if v >> 63 != 0 { -mag } else { mag }
}

fn stream<'a>(kind: u8, data: &'a [u8]) -> Result<Box<dyn Read + 'a>> {
    match kind {
        0 => Ok(Box::new(data)),
        1 => compression::make_reader(Algo::Bzip2, data),
        2 => compression::make_reader(Algo::Brotli, data),
        _ => Err(Error::Unsupported(format!(
            "bsdiff: compressor type {kind}"
        ))),
    }
}

fn fill(r: &mut dyn Read, buf: &mut [u8], what: &str) -> Result<()> {
    r.read_exact(buf)
        .map_err(|e| invalid(&format!("{what} stream: {e}")))
}

/// Apply `patch` to `old`. The output may not exceed `max_new` bytes.
pub(crate) fn bspatch(old: &[u8], patch: &[u8], max_new: u64) -> Result<Vec<u8>> {
    let h = patch
        .get(..HEADER)
        .ok_or_else(|| invalid("truncated header"))?;
    let kinds = if &h[..8] == b"BSDIFF40" {
        [1, 1, 1]
    } else if &h[..5] == b"BSDF2" {
        [h[5], h[6], h[7]]
    } else {
        return Err(invalid("bad magic"));
    };
    let (ctrl_len, diff_len, size) = (offtin(&h[8..16]), offtin(&h[16..24]), offtin(&h[24..32]));
    let body = &patch[HEADER..];
    let ctrl_len = usize::try_from(ctrl_len)
        .ok()
        .filter(|&l| l <= body.len())
        .ok_or_else(|| invalid("control stream out of range"))?;
    let diff_len = usize::try_from(diff_len)
        .ok()
        .filter(|&l| l <= body.len() - ctrl_len)
        .ok_or_else(|| invalid("diff stream out of range"))?;
    let size = u64::try_from(size)
        .ok()
        .filter(|&s| s <= max_new)
        .and_then(|s| usize::try_from(s).ok())
        .ok_or_else(|| invalid("output size out of range"))?;
    let (ctrl, rest) = body.split_at(ctrl_len);
    let (diff, extra) = rest.split_at(diff_len);
    let mut ctrl = stream(kinds[0], ctrl)?;
    let mut diff = stream(kinds[1], diff)?;
    let mut extra = stream(kinds[2], extra)?;

    let mut out = vec![0u8; size];
    let mut pos = 0usize;
    let mut old_pos = 0i64;
    let mut idle = 0u32;
    while pos < size {
        let mut triple = [0; 24];
        fill(ctrl.as_mut(), &mut triple, "control")?;
        let (add, copy, seek) = (
            offtin(&triple[..8]),
            offtin(&triple[8..16]),
            offtin(&triple[16..]),
        );
        let left = (size - pos) as u64;
        let add = u64::try_from(add)
            .ok()
            .filter(|&a| a <= left)
            .ok_or_else(|| invalid("add length out of range"))? as usize;
        let copy = u64::try_from(copy)
            .ok()
            .filter(|&c| c <= left - add as u64)
            .ok_or_else(|| invalid("copy length out of range"))? as usize;
        if add == 0 && copy == 0 {
            idle += 1;
            if idle > MAX_IDLE_TRIPLES {
                return Err(invalid("control stream makes no progress"));
            }
        } else {
            idle = 0;
        }
        // Diff bytes are added to the old file; outside it they stand alone.
        let mut done = 0;
        while done < add {
            let n = (add - done).min(CHUNK);
            let dst = &mut out[pos + done..pos + done + n];
            fill(diff.as_mut(), dst, "diff")?;
            let at = old_pos.saturating_add(done as i64);
            for (i, b) in dst.iter_mut().enumerate() {
                let o = at.saturating_add(i as i64);
                if let Some(&ob) = usize::try_from(o).ok().and_then(|o| old.get(o)) {
                    *b = b.wrapping_add(ob);
                }
            }
            done += n;
        }
        pos += add;
        old_pos = old_pos.saturating_add(add as i64);
        fill(extra.as_mut(), &mut out[pos..pos + copy], "extra")?;
        pos += copy;
        old_pos = old_pos.saturating_add(seek);
    }
    Ok(out)
}
