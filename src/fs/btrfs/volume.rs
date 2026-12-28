//! Btrfs member devices and logical-to-physical chunk mapping for every
//! block-group profile, including RAID5/6 parity reconstruction.

use super::{invalid, le16, le64, unsupported};
use crate::block::BlockDevice;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::sync::Mutex;

pub(super) const DATA: u64 = 1;
pub(super) const SYSTEM: u64 = 2;
pub(super) const METADATA: u64 = 4;
const RAID0: u64 = 1 << 3;
const RAID1: u64 = 1 << 4;
const DUP: u64 = 1 << 5;
const RAID10: u64 = 1 << 6;
const RAID5: u64 = 1 << 7;
const RAID6: u64 = 1 << 8;
const RAID1C3: u64 = 1 << 9;
const RAID1C4: u64 = 1 << 10;
const PROFILES: u64 = RAID0 | RAID1 | DUP | RAID10 | RAID5 | RAID6 | RAID1C3 | RAID1C4;
/// Largest piece rebuilt from parity in one pass.
const REBUILD_STEP: usize = 1 << 16;

struct Stripe {
    devid: u64,
    offset: u64,
}

pub(super) struct Chunk {
    len: u64,
    kind: u64,
    stripe_len: u64,
    sub_stripes: u64,
    stripes: Vec<Stripe>,
}

impl Chunk {
    /// Decode a chunk item: 48 fixed bytes, then 32 bytes per stripe.
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 48 {
            return Err(invalid("short chunk item"));
        }
        let len = le64(b, 0);
        let stripe_len = le64(b, 16);
        let kind = le64(b, 24);
        let n = usize::from(le16(b, 44));
        let sub_stripes = u64::from(le16(b, 46));
        if kind & !(DATA | SYSTEM | METADATA | PROFILES) != 0 || (kind & PROFILES).count_ones() > 1
        {
            return Err(unsupported("unknown chunk profile"));
        }
        let (stripes, rest) = b[48..].as_chunks::<32>();
        let valid = match kind & PROFILES {
            RAID10 => sub_stripes != 0 && (n as u64).is_multiple_of(sub_stripes),
            RAID5 => n >= 2,
            RAID6 => n >= 3,
            _ => true,
        };
        if kind & (DATA | SYSTEM | METADATA) == 0
            || len == 0
            || stripe_len == 0
            || n == 0
            || stripes.len() != n
            || !rest.is_empty()
            || !valid
        {
            return Err(invalid("invalid chunk length or stripe count"));
        }
        Ok(Self {
            len,
            kind,
            stripe_len,
            sub_stripes,
            stripes: stripes
                .iter()
                .map(|s| Stripe {
                    devid: le64(s, 0),
                    offset: le64(s, 8),
                })
                .collect(),
        })
    }

    pub fn kind(&self) -> u64 {
        self.kind
    }

    fn parity(&self) -> usize {
        match self.kind & PROFILES {
            RAID5 => 1,
            RAID6 => 2,
            _ => 0,
        }
    }
}

/// The devices of one filesystem and its logical chunk map.
pub(super) struct Volume {
    /// Device id of the device the caller passes to every call.
    primary: u64,
    /// Further member devices, keyed by device id.
    members: Mutex<BTreeMap<u64, Box<dyn BlockDevice>>>,
    chunks: BTreeMap<u64, Chunk>,
}

impl Volume {
    pub fn new(primary: u64) -> Self {
        Self {
            primary,
            members: Mutex::new(BTreeMap::new()),
            chunks: BTreeMap::new(),
        }
    }

    pub fn add_member(&mut self, devid: u64, dev: Box<dyn BlockDevice>) -> Result<()> {
        let members = self
            .members
            .get_mut()
            .map_err(|_| invalid("member device lock poisoned"))?;
        if devid == self.primary || members.insert(devid, dev).is_some() {
            return Err(Error::InvalidArgument(format!(
                "btrfs: device id {devid} supplied twice"
            )));
        }
        Ok(())
    }

    pub fn insert(&mut self, start: u64, chunk: Chunk) -> Result<()> {
        let end = start
            .checked_add(chunk.len)
            .ok_or_else(|| invalid("chunk address overflow"))?;
        if self
            .chunks
            .range(..end)
            .next_back()
            .is_some_and(|(&s, c)| s.saturating_add(c.len) > start)
        {
            return Err(invalid("overlapping logical chunks"));
        }
        self.chunks.insert(start, chunk);
        Ok(())
    }

    pub fn replace_chunks(&mut self, chunks: Vec<(u64, Chunk)>) -> Result<()> {
        self.chunks.clear();
        chunks
            .into_iter()
            .try_for_each(|(start, chunk)| self.insert(start, chunk))
    }

    /// Every device id the chunk map refers to, in ascending order.
    pub fn device_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self
            .chunks
            .values()
            .flat_map(|c| c.stripes.iter().map(|s| s.devid))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Whether a device with this id was supplied.
    pub fn present(&self, devid: u64) -> bool {
        devid == self.primary || self.members.lock().is_ok_and(|m| m.contains_key(&devid))
    }

    fn chunk(&self, addr: u64) -> Result<(u64, &Chunk)> {
        let (&start, chunk) = self
            .chunks
            .range(..=addr)
            .next_back()
            .ok_or_else(|| invalid("unmapped logical address"))?;
        let within = addr - start;
        if within >= chunk.len {
            return Err(invalid("unmapped logical address"));
        }
        Ok((within, chunk))
    }

    /// Number of distinct ways to obtain the bytes at `addr`.
    pub fn copies(&self, addr: u64) -> usize {
        let Ok((_, chunk)) = self.chunk(addr) else {
            return 1;
        };
        match chunk.kind & PROFILES {
            RAID1 | DUP | RAID1C3 | RAID1C4 => chunk.stripes.len(),
            RAID10 => chunk.sub_stripes as usize,
            RAID5 | RAID6 => 2,
            _ => 1,
        }
    }

    fn read_dev(
        &self,
        dev: &mut dyn BlockDevice,
        devid: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        let mut read = |dev: &mut dyn BlockDevice| {
            let size = dev.total_size();
            if offset > size || buf.len() as u64 > size - offset {
                return Err(Error::OutOfBounds {
                    offset,
                    len: buf.len() as u64,
                    size,
                });
            }
            dev.read_at(offset, buf)
        };
        if devid == self.primary {
            return read(dev);
        }
        let mut members = self
            .members
            .lock()
            .map_err(|_| invalid("member device lock poisoned"))?;
        match members.get_mut(&devid) {
            Some(member) => read(member.as_mut()),
            None => Err(Error::Unsupported(format!(
                "btrfs: member device {devid} of a multi-device volume was not supplied"
            ))),
        }
    }

    fn read_stripe(
        &self,
        dev: &mut dyn BlockDevice,
        chunk: &Chunk,
        index: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        let stripe = usize::try_from(index)
            .ok()
            .and_then(|i| chunk.stripes.get(i))
            .ok_or_else(|| invalid("stripe index out of range"))?;
        let at = stripe
            .offset
            .checked_add(offset)
            .ok_or_else(|| invalid("stripe offset overflow"))?;
        self.read_dev(dev, stripe.devid, at, buf)
    }

    /// Read logical bytes whose chunk carries one of the `role` type
    /// bits. `attempt` selects which copy is tried first: mirrored
    /// profiles rotate their mirrors, parity profiles rebuild from the
    /// remaining members instead of reading the data stripe.
    pub fn read(
        &self,
        dev: &mut dyn BlockDevice,
        mut addr: u64,
        mut buf: &mut [u8],
        role: u64,
        attempt: usize,
    ) -> Result<()> {
        while !buf.is_empty() {
            let (within, chunk) = self.chunk(addr)?;
            if chunk.kind & role == 0 {
                return Err(invalid("extent in a chunk of the wrong type"));
            }
            let left = usize::try_from(chunk.len - within).unwrap_or(usize::MAX);
            let n = match chunk.kind & PROFILES {
                0 => {
                    let n = buf.len().min(left);
                    self.read_stripe(dev, chunk, 0, within, &mut buf[..n])?;
                    n
                }
                RAID1 | DUP | RAID1C3 | RAID1C4 => {
                    let n = buf.len().min(left);
                    self.read_mirror(dev, chunk, 0, chunk.stripes.len(), within, attempt, n, buf)?;
                    n
                }
                profile => {
                    let stripe_nr = within / chunk.stripe_len;
                    let stripe_off = within % chunk.stripe_len;
                    let room = usize::try_from(chunk.stripe_len - stripe_off).unwrap_or(usize::MAX);
                    let n = buf.len().min(left).min(room);
                    let count = chunk.stripes.len() as u64;
                    // Offset of this row of stripes within each device
                    // extent, plus the position inside the stripe.
                    let at = |row: u64| {
                        row.checked_mul(chunk.stripe_len)
                            .and_then(|v| v.checked_add(stripe_off))
                            .ok_or_else(|| invalid("stripe offset overflow"))
                    };
                    match profile {
                        RAID0 => {
                            let off = at(stripe_nr / count)?;
                            self.read_stripe(dev, chunk, stripe_nr % count, off, &mut buf[..n])?;
                        }
                        RAID10 => {
                            let groups = count / chunk.sub_stripes;
                            let first = (stripe_nr % groups) * chunk.sub_stripes;
                            let off = at(stripe_nr / groups)?;
                            self.read_mirror(
                                dev,
                                chunk,
                                first as usize,
                                chunk.sub_stripes as usize,
                                off,
                                attempt,
                                n,
                                buf,
                            )?;
                        }
                        _ => {
                            let data = count - chunk.parity() as u64;
                            let row = stripe_nr / data;
                            let column = stripe_nr % data;
                            let off = at(row)?;
                            let direct = if attempt == 0 {
                                let index = (column + row % count) % count;
                                self.read_stripe(dev, chunk, index, off, &mut buf[..n])
                            } else {
                                Err(invalid("stripe skipped"))
                            };
                            if direct.is_err() {
                                for (i, piece) in buf[..n].chunks_mut(REBUILD_STEP).enumerate() {
                                    let off = off
                                        .checked_add((i * REBUILD_STEP) as u64)
                                        .ok_or_else(|| invalid("stripe offset overflow"))?;
                                    self.rebuild(dev, chunk, row, column, off, piece)?;
                                }
                            }
                        }
                    }
                    n
                }
            };
            addr = addr
                .checked_add(n as u64)
                .ok_or_else(|| invalid("logical address overflow"))?;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    /// Read from the mirrors `first..first + count`, starting with the
    /// one `attempt` selects and falling back to the others.
    #[allow(clippy::too_many_arguments)]
    fn read_mirror(
        &self,
        dev: &mut dyn BlockDevice,
        chunk: &Chunk,
        first: usize,
        count: usize,
        offset: u64,
        attempt: usize,
        n: usize,
        buf: &mut [u8],
    ) -> Result<()> {
        let mut last = invalid("chunk has no stripes");
        for k in 0..count {
            let index = first + (attempt % count + k) % count;
            match self.read_stripe(dev, chunk, index as u64, offset, &mut buf[..n]) {
                Ok(()) => return Ok(()),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Rebuild `out`, part of data column `column` in stripe row `row`,
    /// from the other columns and the P (and, for RAID6, Q) stripes.
    fn rebuild(
        &self,
        dev: &mut dyn BlockDevice,
        chunk: &Chunk,
        row: u64,
        column: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<()> {
        let count = chunk.stripes.len() as u64;
        let data = count - chunk.parity() as u64;
        let raid6 = chunk.parity() == 2;
        // Columns 0..data hold data, then P, then Q, all rotated by row.
        let index = |column: u64| (column + row % count) % count;
        let gf = Gf::new();
        let mut scratch = vec![0; out.len()];
        let mut p = vec![0; out.len()];
        let mut q = vec![0; if raid6 { out.len() } else { 0 }];
        let mut lost = None;
        for other in (0..data).filter(|&c| c != column) {
            if self
                .read_stripe(dev, chunk, index(other), offset, &mut scratch)
                .is_err()
            {
                if !raid6 || lost.replace(other).is_some() {
                    return Err(Error::Unsupported(
                        "btrfs: too many member devices missing to rebuild a RAID5/6 stripe".into(),
                    ));
                }
                continue;
            }
            xor(&mut p, &scratch);
            if raid6 {
                gf.mul_xor(&mut q, &scratch, gf.pow(other));
            }
        }
        let have_p = self
            .read_stripe(dev, chunk, index(data), offset, &mut scratch)
            .map(|()| xor(&mut p, &scratch));
        // `p` is now the XOR of the lost columns, when P was readable.
        if have_p.is_ok() && lost.is_none() {
            out.copy_from_slice(&p);
            return Ok(());
        }
        if !raid6 {
            return have_p;
        }
        self.read_stripe(dev, chunk, index(data + 1), offset, &mut scratch)?;
        xor(&mut q, &scratch);
        // `q` is now the sum of g^c * D_c over the lost columns.
        match lost {
            None => {
                let inverse = gf.inverse(gf.pow(column));
                out.fill(0);
                gf.mul_xor(out, &q, inverse);
            }
            Some(other) => {
                have_p?;
                // D_x ^ D_y = p and g^x D_x ^ g^y D_y = q.
                gf.mul_xor(&mut q, &p, gf.pow(other));
                let inverse = gf.inverse(gf.pow(column) ^ gf.pow(other));
                out.fill(0);
                gf.mul_xor(out, &q, inverse);
            }
        }
        Ok(())
    }
}

fn xor(acc: &mut [u8], src: &[u8]) {
    for (a, s) in acc.iter_mut().zip(src) {
        *a ^= s;
    }
}

/// GF(2^8) with the RAID6 polynomial x^8 + x^4 + x^3 + x^2 + 1.
struct Gf {
    exp: [u8; 255],
    log: [u8; 256],
}

impl Gf {
    fn new() -> Self {
        let mut gf = Self {
            exp: [0; 255],
            log: [0; 256],
        };
        let mut value = 1u8;
        for i in 0..255u8 {
            gf.exp[usize::from(i)] = value;
            gf.log[usize::from(value)] = i;
            value = (value << 1) ^ if value & 0x80 != 0 { 0x1d } else { 0 };
        }
        gf
    }

    /// The generator 2 raised to `n`.
    fn pow(&self, n: u64) -> u8 {
        self.exp[(n % 255) as usize]
    }

    fn inverse(&self, a: u8) -> u8 {
        // Zero has no inverse. It arises only from two equal column
        // numbers, which the caller never passes.
        if a == 0 {
            return 0;
        }
        self.exp[(255 - usize::from(self.log[usize::from(a)])) % 255]
    }

    /// `acc ^= src * factor`.
    fn mul_xor(&self, acc: &mut [u8], src: &[u8], factor: u8) {
        if factor == 0 {
            return;
        }
        let shift = usize::from(self.log[usize::from(factor)]);
        for (a, &s) in acc.iter_mut().zip(src) {
            if s != 0 {
                *a ^= self.exp[(usize::from(self.log[usize::from(s)]) + shift) % 255];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Gf;

    #[test]
    fn gf256_matches_the_raid6_field() {
        let gf = Gf::new();
        // Powers of the generator in GF(2^8) mod 0x11d.
        assert_eq!(
            [gf.pow(0), gf.pow(1), gf.pow(7), gf.pow(8), gf.pow(9)],
            [1, 2, 0x80, 0x1d, 0x3a]
        );
        assert_eq!(gf.pow(255), 1);
        for a in 1..=255u8 {
            let mut product = [0];
            gf.mul_xor(&mut product, &[a], gf.inverse(a));
            assert_eq!(product, [1]);
        }
    }
}
