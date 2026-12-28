//! dm-integrity's on-disk format, read-only — the tag store under a
//! LUKS2 `--integrity` volume.
//!
//! Written from the kernel's format description
//! (`Documentation/admin-guide/device-mapper/dm-integrity.rst`) and the
//! layout arithmetic of `drivers/md/dm-integrity.c`. With the data and
//! the metadata on one device (the only arrangement LUKS2 uses) it is:
//!
//! ```text
//!   sector 0           superblock (4096 bytes reserved)
//!   sector 8           journal: `journal_sections` sections
//!   initial_sectors    area 0: metadata run (tags), then 2^k data sectors
//!                      area 1: metadata run, data
//!                      …
//! ```
//!
//! `2^k` is `interleave_sectors`; a metadata run holds one `tag_size`
//! tag per data block of its area, padded to 4096 bytes (or, on volumes
//! without the fixed-padding flag, to 256 sectors).
//!
//! ## Superblock (little-endian)
//!
//! ```text
//!    0  8  magic "integrt\0"
//!    8  1  version
//!    9  1  log2_interleave_sectors
//!   10  2  integrity_tag_size
//!   12  4  journal_sections
//!   16  8  provided_data_sectors
//!   24  4  flags
//!   28  1  log2_sectors_per_block
//!   29  1  log2_blocks_per_bitmap_bit
//!   32  8  recalc_sector
//!   48 16  salt
//! ```
//!
//! ## Journal
//!
//! A write goes to the journal first — data *and* tag — and is copied to
//! its place later, so an image taken from a crashed (or live) device can
//! hold blocks that exist only in the journal. Each section is eight
//! sectors of entries followed by the entries' data blocks:
//!
//! ```text
//!   entry n is in entry sector n mod 8, at slot n div 8:
//!   entry:  sector (u64; high word 0xffffffff = unused)
//!           last_bytes[sectors_per_block] (u64 each)
//!           tag[tag_size]                      padded to 8 bytes
//! ```
//!
//! Every sector of a section — entry sectors and data sectors alike —
//! ends in an 8-byte commit id, `(0x1111111111111111 × (seq + 1)) ^
//! (section << 32 | sector)`; a data sector's real last eight bytes are
//! the entry's `last_bytes`. A section belongs to a commit only if all
//! its sectors carry that commit's id. [`Integrity::open`] replays the
//! journal the way the kernel does on activation, but into an in-memory
//! overlay: nothing is written.

use std::collections::BTreeMap;

use crate::Result;
use crate::block::BlockDevice;

const MAGIC: &[u8; 8] = b"integrt\0";
/// Sectors reserved for the superblock.
const SB_SECTORS: u64 = 8;
/// Entry sectors at the head of each journal section.
const JOURNAL_BLOCK_SECTORS: u64 = 8;
/// Bytes of a journal sector before its commit id.
const JOURNAL_SECTOR_DATA: u64 = 504;
const N_COMMIT_IDS: usize = 4;
/// Largest journal scanned at open (16 GiB; the kernel's default tops
/// out far below). Bounds the per-section table kept while replaying.
const MAX_JOURNAL_SECTORS: u64 = 16 << 21;

/// The journal carries a keyed MAC.
const FLAG_HAVE_JOURNAL_MAC: u32 = 1;
/// Tags past `recalc_sector` have not been computed yet.
const FLAG_RECALCULATING: u32 = 2;
/// Bitmap mode: the journal area holds a dirty bitmap instead.
const FLAG_DIRTY_BITMAP: u32 = 4;
/// Metadata runs are padded to 4096 bytes rather than 256 sectors.
const FLAG_FIXED_PADDING: u32 = 8;
/// Tags live in the device's own per-sector metadata (NVMe PI), not in
/// the image.
const FLAG_INLINE: u32 = 0x20;

fn bad(msg: impl Into<String>) -> crate::Error {
    crate::Error::InvalidImage(format!("dm-integrity: {}", msg.into()))
}

/// A block whose current contents are still in the journal.
struct Journaled {
    /// Byte offset on the device of the journal copy of the block.
    data_pos: u64,
    /// The real last eight bytes of each 512-byte sector of the block
    /// (the journal copy has a commit id there).
    last_bytes: Vec<[u8; 8]>,
    tag: Vec<u8>,
}

/// An opened dm-integrity device.
pub(crate) struct Integrity {
    /// Byte offset of the superblock on the underlying device.
    start: u64,
    tag_size: usize,
    log2_interleave: u32,
    log2_sectors_per_block: u32,
    provided_sectors: u64,
    /// Sectors before area 0.
    initial_sectors: u64,
    /// Sectors of one metadata run.
    metadata_run: u64,
    recalc_sector: Option<u64>,
    /// Blocks to take from the journal, keyed by data sector.
    overlay: BTreeMap<u64, Journaled>,
}

impl std::fmt::Debug for Integrity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Integrity")
            .field("tag_size", &self.tag_size)
            .field("provided_sectors", &self.provided_sectors)
            .field("journaled_blocks", &self.overlay.len())
            .finish()
    }
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(w)
}

impl Integrity {
    /// Open the dm-integrity device whose superblock is at byte `start`
    /// of `dev`, replaying its journal into memory.
    pub(crate) fn open(dev: &mut dyn BlockDevice, start: u64) -> Result<Self> {
        let dev_size = dev.total_size();
        let avail_sectors = dev_size
            .checked_sub(start)
            .ok_or_else(|| bad("superblock offset is past the end of the device"))?
            / 512;
        let mut sb = [0u8; 64];
        dev.read_at(start, &mut sb)?;
        if &sb[..8] != MAGIC {
            return Err(bad("no superblock where the LUKS2 segment starts"));
        }
        let version = sb[8];
        let log2_interleave = sb[9] as u32;
        let tag_size = le16(&sb, 10) as usize;
        let journal_sections = le32(&sb, 12) as u64;
        let provided_sectors = le64(&sb, 16);
        let flags = le32(&sb, 24);
        let log2_sectors_per_block = sb[28] as u32;
        let recalc_sector = le64(&sb, 32);

        if !(1..=5).contains(&version) {
            return Err(crate::Error::Unsupported(format!(
                "dm-integrity: superblock version {version} is not implemented"
            )));
        }
        if flags & FLAG_INLINE != 0 {
            return Err(crate::Error::Unsupported(
                "dm-integrity: inline mode keeps the tags in the drive's own sector metadata, \
                 which a disk image does not contain"
                    .into(),
            ));
        }
        if log2_interleave == 0 {
            return Err(crate::Error::Unsupported(
                "dm-integrity: the tags are on a separate metadata device".into(),
            ));
        }
        if !(3..=31).contains(&log2_interleave) {
            return Err(bad(format!("log2_interleave_sectors {log2_interleave}")));
        }
        if log2_sectors_per_block > 3 || log2_sectors_per_block > log2_interleave {
            return Err(bad(format!(
                "log2_sectors_per_block {log2_sectors_per_block}"
            )));
        }
        if tag_size == 0 {
            return Err(bad("tag size is 0"));
        }
        if journal_sections == 0 {
            return Err(bad("no journal sections"));
        }
        let spb = 1u64 << log2_sectors_per_block;

        // Journal geometry.
        let entry_size = (8 + 8 * spb + tag_size as u64).div_ceil(8) * 8;
        let sector_space = if flags & FLAG_HAVE_JOURNAL_MAC != 0 {
            JOURNAL_SECTOR_DATA - 8
        } else {
            JOURNAL_SECTOR_DATA
        };
        let entries_per_sector = sector_space / entry_size;
        if entries_per_sector == 0 {
            return Err(bad(format!(
                "a {tag_size}-byte tag leaves no room for journal entries"
            )));
        }
        let section_entries = entries_per_sector * JOURNAL_BLOCK_SECTORS;
        let section_sectors = (section_entries << log2_sectors_per_block) + JOURNAL_BLOCK_SECTORS;
        let initial_sectors = section_sectors
            .checked_mul(journal_sections)
            .and_then(|j| j.checked_add(SB_SECTORS))
            .filter(|&i| i < avail_sectors)
            .ok_or_else(|| bad("the journal does not fit on the device"))?;
        if initial_sectors > MAX_JOURNAL_SECTORS {
            return Err(crate::Error::Unsupported(format!(
                "dm-integrity: a journal of {initial_sectors} sectors is over the \
                 {MAX_JOURNAL_SECTORS} this reader will scan"
            )));
        }

        // Area geometry.
        let padding: u64 = if flags & FLAG_FIXED_PADDING != 0 {
            8 << 9
        } else {
            1 << 9 << 8
        };
        let run_bytes = (tag_size as u64) << (log2_interleave - log2_sectors_per_block);
        let metadata_run = run_bytes.div_ceil(padding) * padding / 512;

        let mut this = Self {
            start,
            tag_size,
            log2_interleave,
            log2_sectors_per_block,
            provided_sectors,
            initial_sectors,
            metadata_run,
            recalc_sector: (flags & FLAG_RECALCULATING != 0).then_some(recalc_sector),
            overlay: BTreeMap::new(),
        };
        if provided_sectors == 0 || !provided_sectors.is_multiple_of(spb) {
            return Err(bad(format!("provided_data_sectors {provided_sectors}")));
        }
        // The last data sector has to exist.
        let last = this
            .data_pos(provided_sectors - 1)
            .and_then(|p| p.checked_add(512))
            .ok_or_else(|| bad("data area overflows"))?;
        if last > dev_size {
            return Err(bad(format!(
                "{provided_sectors} data sectors do not fit on a {dev_size}-byte device"
            )));
        }

        if flags & FLAG_DIRTY_BITMAP == 0 {
            if flags & FLAG_HAVE_JOURNAL_MAC != 0 {
                return Err(crate::Error::Unsupported(
                    "dm-integrity: the journal is protected by a keyed MAC or encrypted; \
                     it cannot be replayed without that key"
                        .into(),
                ));
            }
            this.replay_journal(
                dev,
                journal_sections,
                section_sectors,
                section_entries,
                entry_size,
            )?;
        }
        Ok(this)
    }

    /// Data sectors (512-byte units) the device provides.
    pub(crate) fn provided_sectors(&self) -> u64 {
        self.provided_sectors
    }

    /// Bytes of data one tag covers.
    pub(crate) fn block_bytes(&self) -> u64 {
        512 << self.log2_sectors_per_block
    }

    pub(crate) fn tag_size(&self) -> usize {
        self.tag_size
    }

    /// Blocks whose live copy is in the journal.
    pub(crate) fn journaled_blocks(&self) -> usize {
        self.overlay.len()
    }

    fn sectors_per_block(&self) -> u64 {
        1 << self.log2_sectors_per_block
    }

    /// Sector (from `start`) of the metadata run of `area`.
    fn area_base(&self, area: u64) -> Option<u64> {
        let stride = (1u64 << self.log2_interleave).checked_add(self.metadata_run)?;
        area.checked_mul(stride)?.checked_add(self.initial_sectors)
    }

    /// Byte position on the device of data sector `sector`.
    fn data_pos(&self, sector: u64) -> Option<u64> {
        let area = sector >> self.log2_interleave;
        let offset = sector & ((1u64 << self.log2_interleave) - 1);
        let s = self
            .area_base(area)?
            .checked_add(self.metadata_run)?
            .checked_add(offset)?;
        s.checked_mul(512)?.checked_add(self.start)
    }

    /// Byte position on the device of the tag of the block at `sector`.
    fn tag_pos(&self, sector: u64) -> Option<u64> {
        let area = sector >> self.log2_interleave;
        let offset = sector & ((1u64 << self.log2_interleave) - 1);
        let block = offset >> self.log2_sectors_per_block;
        self.area_base(area)?
            .checked_mul(512)?
            .checked_add(block.checked_mul(self.tag_size as u64)?)?
            .checked_add(self.start)
    }

    /// Read `data.len() / 512` sectors starting at data sector `sector`
    /// (block-aligned, whole blocks), and their tags — one `tag_size` tag
    /// per block — into `tags`.
    pub(crate) fn read(
        &self,
        dev: &mut dyn BlockDevice,
        sector: u64,
        data: &mut [u8],
        tags: &mut [u8],
    ) -> Result<()> {
        let spb = self.sectors_per_block();
        let block_bytes = (spb * 512) as usize;
        let blocks = data.len() / block_bytes;
        let end = (blocks as u64)
            .checked_mul(spb)
            .and_then(|n| sector.checked_add(n))
            .filter(|&e| e <= self.provided_sectors);
        let Some(end) = end else {
            return Err(crate::Error::OutOfBounds {
                offset: sector.saturating_mul(512),
                len: data.len() as u64,
                size: self.provided_sectors.saturating_mul(512),
            });
        };
        if !sector.is_multiple_of(spb)
            || data.len() != blocks * block_bytes
            || tags.len() != blocks * self.tag_size
        {
            return Err(crate::Error::InvalidArgument(
                "dm-integrity: read is not in whole blocks".into(),
            ));
        }
        if let Some(recalc) = self.recalc_sector
            && end > recalc
        {
            return Err(bad(format!(
                "sector {sector} is past recalc_sector {recalc}: its tags were never computed"
            )));
        }

        // Contiguous runs: split at area boundaries and at journaled
        // blocks.
        let overflow = || bad("position overflows");
        let mut s = sector;
        let mut d = data;
        let mut t = tags;
        while s < end {
            if let Some(j) = self.overlay.get(&s) {
                let (db, drest) = d.split_at_mut(block_bytes);
                let (tb, trest) = t.split_at_mut(self.tag_size);
                dev.read_at(j.data_pos, db)?;
                for (sec, last) in db.chunks_exact_mut(512).zip(&j.last_bytes) {
                    sec[504..].copy_from_slice(last);
                }
                tb.copy_from_slice(&j.tag);
                (d, t) = (drest, trest);
                s += spb;
                continue;
            }
            let area_end = ((s >> self.log2_interleave) + 1)
                .checked_shl(self.log2_interleave)
                .ok_or_else(overflow)?;
            let mut run_end = end.min(area_end);
            if let Some((&next, _)) = self.overlay.range(s..run_end).next() {
                run_end = next;
            }
            let run_blocks = ((run_end - s) / spb) as usize;
            let (db, drest) = d.split_at_mut(run_blocks * block_bytes);
            let (tb, trest) = t.split_at_mut(run_blocks * self.tag_size);
            dev.read_at(self.data_pos(s).ok_or_else(overflow)?, db)?;
            dev.read_at(self.tag_pos(s).ok_or_else(overflow)?, tb)?;
            (d, t) = (drest, trest);
            s = run_end;
        }
        Ok(())
    }

    /// Work out which journal sections hold a committed transaction that
    /// was never written back, and index their entries.
    fn replay_journal(
        &mut self,
        dev: &mut dyn BlockDevice,
        sections: u64,
        section_sectors: u64,
        section_entries: u64,
        entry_size: u64,
    ) -> Result<()> {
        let spb = self.sectors_per_block();
        let journal_pos = self.start + SB_SECTORS * 512;
        let section_bytes = section_sectors * 512;
        // `initial_sectors` was checked against the device, so the whole
        // journal — and this per-section table — fits in it.
        let section_len = usize::try_from(section_bytes).map_err(|_| bad("journal section"))?;
        let mut buf = vec![0u8; section_len];

        // The commit sequence every sector of a section agrees on, if
        // they agree.
        let mut seq_of: Vec<Option<u8>> = Vec::new();
        let mut used = [false; N_COMMIT_IDS];
        let mut max_section = [0u64; N_COMMIT_IDS];
        let mut empty = true;
        for i in 0..sections {
            dev.read_at(journal_pos + i * section_bytes, &mut buf)?;
            let mut agreed: Option<Option<usize>> = None;
            for (j, sec) in buf.chunks_exact(512).enumerate() {
                let id = le64(sec, 504) ^ ((i << 32) ^ j as u64);
                let k = (0..N_COMMIT_IDS)
                    .find(|&k| id == 0x1111_1111_1111_1111u64.wrapping_mul(k as u64 + 1));
                let Some(k) = k else {
                    // Not a journal this code can read (never written,
                    // encrypted, or torn): the kernel discards it too.
                    return Ok(());
                };
                used[k] = true;
                max_section[k] = i;
                agreed = match agreed {
                    None => Some(Some(k)),
                    Some(Some(prev)) if prev == k => agreed,
                    _ => Some(None),
                };
            }
            seq_of.push(agreed.flatten().map(|k| k as u8));
            if empty {
                for n in 0..section_entries {
                    let at = ((n % JOURNAL_BLOCK_SECTORS) * 512
                        + (n / JOURNAL_BLOCK_SECTORS) * entry_size)
                        as usize;
                    if le32(&buf, at + 4) != u32::MAX {
                        empty = false;
                        break;
                    }
                }
            }
        }

        let prev = |s: usize| (s + N_COMMIT_IDS - 1) % N_COMMIT_IDS;
        let next = |s: usize| (s + 1) % N_COMMIT_IDS;
        let unused = if !used[N_COMMIT_IDS - 1] {
            let mut u = N_COMMIT_IDS - 1;
            while u > 0 && !used[u - 1] {
                u -= 1;
            }
            u
        } else {
            match (0..N_COMMIT_IDS).find(|&k| !used[k]) {
                Some(u) => u,
                // Every id in use: inconsistent, nothing to replay.
                None => return Ok(()),
            }
        };
        let last_used = prev(unused);
        let mut want = prev(last_used);
        if !used[want] && used[prev(want)] {
            empty = true;
        }
        if empty {
            return Ok(());
        }
        let mut i = max_section[last_used] + 1;
        if i >= sections {
            want = next(want);
            i = 0;
        }

        for _ in 0..sections {
            if seq_of.get(i as usize).copied().flatten() != Some(want as u8) {
                // Torn by a crash mid-commit: the rest is not replayed.
                break;
            }
            dev.read_at(
                journal_pos + i * section_bytes,
                &mut buf[..(JOURNAL_BLOCK_SECTORS * 512) as usize],
            )?;
            for n in 0..section_entries {
                let at = ((n % JOURNAL_BLOCK_SECTORS) * 512
                    + (n / JOURNAL_BLOCK_SECTORS) * entry_size) as usize;
                let entry = &buf[at..at + entry_size as usize];
                if le32(entry, 4) == u32::MAX {
                    continue;
                }
                let sector = le64(entry, 0) & !(spb - 1);
                if sector >= self.provided_sectors {
                    continue;
                }
                let last_bytes = entry[8..8 + 8 * spb as usize]
                    .chunks_exact(8)
                    .map(|c| {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(c);
                        b
                    })
                    .collect();
                let tag_at = 8 + 8 * spb as usize;
                let data_sector = JOURNAL_BLOCK_SECTORS + (n << self.log2_sectors_per_block);
                // Later entries supersede earlier ones, as the kernel's
                // in-order replay would.
                self.overlay.insert(
                    sector,
                    Journaled {
                        data_pos: journal_pos + i * section_bytes + data_sector * 512,
                        last_bytes,
                        tag: entry[tag_at..tag_at + self.tag_size].to_vec(),
                    },
                );
            }
            i += 1;
            if i >= sections {
                want = next(want);
                i = 0;
            }
        }
        Ok(())
    }
}
