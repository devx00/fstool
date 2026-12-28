//! XDR-encoded nvlists: vdev labels, the MOS pool config and SA xattrs.

use super::bad;
use crate::{Error, Result};

/// Deepest nesting accepted (a vdev tree is root → top → leaf, plus slack).
const MAX_DEPTH: u32 = 24;

#[derive(Debug, Clone)]
pub(crate) enum Nv {
    Flag,
    U64(u64),
    Str(String),
    Bytes(Vec<u8>),
    List(NvList),
    Lists(Vec<NvList>),
    /// A type the reader has no use for.
    Other,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct NvList(pub Vec<(String, Nv)>);

impl NvList {
    pub fn get(&self, name: &str) -> Option<&Nv> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }
    pub fn u64(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(Nv::U64(v)) => Some(*v),
            _ => None,
        }
    }
    pub fn str(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Nv::Str(v)) => Some(v),
            _ => None,
        }
    }
    pub fn list(&self, name: &str) -> Option<&NvList> {
        match self.get(name) {
            Some(Nv::List(v)) => Some(v),
            _ => None,
        }
    }
    pub fn lists(&self, name: &str) -> &[NvList] {
        match self.get(name) {
            Some(Nv::Lists(v)) => v,
            _ => &[],
        }
    }
}

struct Xdr<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Xdr<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| bad("truncated nvlist"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64> {
        let hi = self.u32()?;
        let lo = self.u32()?;
        Ok((u64::from(hi) << 32) | u64::from(lo))
    }
    /// `n` bytes padded to a multiple of four.
    fn opaque(&mut self, n: usize) -> Result<&'a [u8]> {
        let padded = n
            .checked_add(3)
            .ok_or_else(|| bad("nvlist length overflow"))?
            & !3;
        Ok(&self.take(padded)?[..n])
    }
    fn string(&mut self) -> Result<String> {
        let n = self.u32()? as usize;
        Ok(String::from_utf8_lossy(self.opaque(n)?).into_owned())
    }
    /// Element count that must fit in what is left of the buffer.
    fn count(&mut self, each: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        if n.saturating_mul(each) > self.buf.len() - self.pos {
            return Err(bad("nvlist array exceeds its buffer"));
        }
        Ok(n)
    }

    fn list(&mut self, depth: u32) -> Result<NvList> {
        if depth > MAX_DEPTH {
            return Err(bad("nvlist nesting too deep"));
        }
        let _version = self.u32()?;
        let _flags = self.u32()?;
        let mut out = Vec::new();
        loop {
            let encoded = self.u32()?;
            let decoded = self.u32()?;
            if encoded == 0 && decoded == 0 {
                return Ok(NvList(out));
            }
            let name = self.string()?;
            let ty = self.u32()?;
            let nelem = self.u32()? as usize;
            let value = match ty {
                1 => Nv::Flag,
                2..=6 | 21..=23 => Nv::U64(u64::from(self.u32()?)),
                7 | 8 | 18 => Nv::U64(self.u64()?),
                27 => {
                    self.u64()?;
                    Nv::Other
                }
                9 => Nv::Str(self.string()?),
                10 => Nv::Bytes(self.opaque(nelem)?.to_vec()),
                11..=14 | 24..=26 => {
                    let n = self.count(4)?;
                    let mut bytes = Vec::with_capacity(n);
                    for _ in 0..n {
                        bytes.push(self.u32()? as u8);
                    }
                    if matches!(ty, 25 | 26) {
                        Nv::Bytes(bytes)
                    } else {
                        Nv::Other
                    }
                }
                15 | 16 => {
                    let n = self.count(8)?;
                    for _ in 0..n {
                        self.u64()?;
                    }
                    Nv::Other
                }
                17 => {
                    for _ in 0..nelem {
                        self.string()?;
                    }
                    Nv::Other
                }
                19 => Nv::List(self.list(depth + 1)?),
                20 => {
                    // Every embedded list costs at least 16 bytes.
                    if nelem.saturating_mul(16) > self.buf.len() - self.pos {
                        return Err(bad("nvlist array exceeds its buffer"));
                    }
                    let mut v = Vec::with_capacity(nelem);
                    for _ in 0..nelem {
                        v.push(self.list(depth + 1)?);
                    }
                    Nv::Lists(v)
                }
                other => return Err(bad(&format!("nvlist value type {other}"))),
            };
            out.push((name, value));
        }
    }
}

/// Parse a packed nvlist (4-byte encoding header, then XDR).
pub(crate) fn parse(buf: &[u8]) -> Result<NvList> {
    match buf {
        [1, _, _, _, ..] => Xdr { buf, pos: 4 }.list(0),
        [0, _, _, _, ..] => Err(Error::Unsupported(
            "zfs: native-encoded nvlist (only XDR is read)".into(),
        )),
        _ => Err(bad("bad nvlist header")),
    }
}
