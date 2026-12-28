//! Address translation for multi-device F2FS volumes.
//!
//! A volume made with `mkfs.f2fs -c dev1[,dev2,...]` numbers its blocks
//! across all its devices in superblock-table order: the device holding
//! the superblock covers `[0, segment0_blkaddr + its segments)`, each
//! further device the next `total_segments << log_blocks_per_seg` blocks
//! (kernel `f2fs_scan_devices`). [`Span`] presents that address space as
//! one read-only [`BlockDevice`], so the rest of the reader keeps
//! addressing blocks by their volume-wide number.

use std::io::{Read, Seek, SeekFrom, Write};

use super::superblock::Superblock;
use crate::block::BlockDevice;
use crate::{Error, Result};

/// Byte offset, in the volume's address space, at which each extra
/// device starts, plus the volume's end: `[start_1, .., start_n, end]`.
/// Empty for a single-device volume.
pub(crate) fn device_bounds(sb: &Superblock) -> Result<Vec<u64>> {
    if sb.devices.is_empty() {
        return Ok(Vec::new());
    }
    let overflow = || Error::InvalidImage("f2fs: device table overflows".into());
    let bs = sb.block_size() as u64;
    let mut bounds = Vec::with_capacity(sb.devices.len());
    let mut end = sb.segment0_blkaddr as u64;
    for d in &sb.devices {
        let blocks = (d.total_segments as u64)
            .checked_shl(sb.log_blocks_per_seg)
            .ok_or_else(overflow)?;
        if blocks == 0 {
            return Err(Error::InvalidImage(
                "f2fs: device table row with no segments".into(),
            ));
        }
        end = end.checked_add(blocks).ok_or_else(overflow)?;
        bounds.push(end.checked_mul(bs).ok_or_else(overflow)?);
    }
    if sb.block_count > end {
        return Err(Error::InvalidImage(format!(
            "f2fs: superblock block_count {} exceeds the {end} blocks of its device table",
            sb.block_count
        )));
    }
    Ok(bounds)
}

/// The devices of a volume as one read-only block device.
pub(crate) struct Span<'a> {
    primary: &'a mut dyn BlockDevice,
    extras: &'a mut [Box<dyn BlockDevice>],
    /// [`device_bounds`]; empty when `extras` is.
    bounds: &'a [u64],
    pos: u64,
}

impl<'a> Span<'a> {
    pub(crate) fn new(
        primary: &'a mut dyn BlockDevice,
        extras: &'a mut [Box<dyn BlockDevice>],
        bounds: &'a [u64],
    ) -> Self {
        Self {
            primary,
            extras,
            bounds,
            pos: 0,
        }
    }
}

impl Read for Span<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.total_size().saturating_sub(self.pos);
        let n = (buf.len() as u64).min(left) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.read_at(self.pos, &mut buf[..n])
            .map_err(std::io::Error::other)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for Span<'_> {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other(
            "f2fs: multi-device volumes are read-only",
        ))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Span<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.total_size() as i128 + d as i128,
        };
        self.pos = u64::try_from(new).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "f2fs: seek out of range")
        })?;
        Ok(self.pos)
    }
}

impl BlockDevice for Span<'_> {
    fn block_size(&self) -> u32 {
        self.primary.block_size()
    }

    fn total_size(&self) -> u64 {
        match self.bounds.last() {
            Some(&end) if !self.extras.is_empty() => end,
            _ => self.primary.total_size(),
        }
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if self.extras.is_empty() {
            return self.primary.read_at(offset, buf);
        }
        let size = self.total_size();
        let len = buf.len() as u64;
        let oob = || Error::OutOfBounds { offset, len, size };
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > size)
        {
            return Err(oob());
        }
        let mut done = 0usize;
        while done < buf.len() {
            let at = offset + done as u64;
            // Device holding `at`: the first whose end lies past it.
            let idx = self.bounds.partition_point(|&end| end <= at);
            let (Some(&dev_end), start) = (
                self.bounds.get(idx),
                if idx == 0 { 0 } else { self.bounds[idx - 1] },
            ) else {
                return Err(oob());
            };
            let n = ((dev_end - at).min((buf.len() - done) as u64)) as usize;
            let chunk = &mut buf[done..done + n];
            if idx == 0 {
                self.primary.read_at(at, chunk)?;
            } else {
                self.extras
                    .get_mut(idx - 1)
                    .ok_or_else(oob)?
                    .read_at(at - start, chunk)?;
            }
            done += n;
        }
        Ok(())
    }

    fn write_at(&mut self, _: u64, _: &[u8]) -> Result<()> {
        Err(Error::Unsupported(
            "f2fs: multi-device volumes are read-only".into(),
        ))
    }
}
