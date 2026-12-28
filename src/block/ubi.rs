//! Read UBI (Unsorted Block Images) flash images: the volume layer that
//! sits between raw NAND/NOR flash and UBIFS (or any other volume
//! content, such as a squashfs in a static volume).
//!
//! A UBI image is a sequence of physical eraseblocks (PEBs) of one size.
//! Every PEB starts with an erase-counter (EC) header and carries a volume
//! identifier (VID) header at the offset the EC header names; both are 64
//! bytes, big-endian, and end in a CRC-32 (seed `0xffffffff`, no final
//! inversion) of the bytes before it:
//!
//! ```text
//! EC   "UBI#" | version | ec u64 | vid_hdr_offset | data_offset | image_seq | crc
//! VID  "UBI!" | version | vol_type | copy_flag | compat | vol_id | lnum |
//!      data_size | used_ebs | data_pad | data_crc | sqnum u64 | crc
//! ```
//!
//! The VID header says which logical eraseblock (LEB) of which volume the
//! PEB holds. When several PEBs claim the same LEB the one with the highest
//! sequence number wins, unless it is an unfinished wear-levelling copy
//! (`copy_flag` set and its data CRC wrong), in which case the older one
//! does. The volume table lives in the two LEBs of the internal layout
//! volume (`0x7fffefff`) as 172-byte records, each with its own CRC; the
//! two LEBs are copies of each other.
//!
//! Nothing but the eraseblock size is needed from outside, and that is
//! found by looking for EC headers ([`Options::peb_size`] overrides it).
//! Erased, torn and corrupt PEBs are skipped; fastmap and other internal
//! volumes are ignored, since the full scan done here supersedes them.
//! Unmapped LEBs of a dynamic volume read as `0xff`, like erased flash.
//!
//! References: the kernel's `drivers/mtd/ubi/ubi-media.h` and
//! `Documentation/driver-api/mtd` / <http://www.linux-mtd.infradead.org/doc/ubi.html>.

use crate::block::BlockDevice;
use crate::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};

const EC_MAGIC: &[u8; 4] = b"UBI#";
const VID_MAGIC: &[u8; 4] = b"UBI!";
/// Size of the EC header and of the VID header.
const HDR: usize = 64;
/// Size of one volume table record.
const VTBL_RECORD: usize = 172;
/// Most volumes a volume table can describe.
const MAX_VOLUMES: usize = 128;
/// First internal volume id; it is the layout volume.
const INTERNAL_VOL_START: u32 = 0x7fff_efff;
const LAYOUT_VOLUME_ID: u32 = INTERNAL_VOL_START;
const VOL_NAME_MAX: usize = 127;
const VID_DYNAMIC: u8 = 1;
const VID_STATIC: u8 = 2;
const FLAG_AUTORESIZE: u8 = 1;
const FLAG_SKIP_CRC_CHECK: u8 = 2;
/// Bytes read per step while searching for EC headers or checksumming.
const CHUNK: usize = 64 * 1024;
/// Eraseblock positions tested to confirm a candidate eraseblock size.
const GEOMETRY_PROBES: u64 = 32;
/// Candidate eraseblock sizes tried before giving up.
const GEOMETRY_CANDIDATES: usize = 256;
/// Block size reported for a volume.
const SECTOR: u32 = 512;

fn invalid(reason: impl AsRef<str>) -> Error {
    Error::InvalidImage(format!("ubi: {}", reason.as_ref()))
}

/// CRC-32 as UBI computes it: seed `0xffffffff`, no final inversion.
fn crc(data: &[u8]) -> u32 {
    !crate::crc::crc32(data)
}

fn be32(buf: &[u8], off: usize) -> u32 {
    let mut word = [0; 4];
    if let Some(src) = buf.get(off..off.saturating_add(4)) {
        word.copy_from_slice(src);
    }
    u32::from_be_bytes(word)
}

fn be64(buf: &[u8], off: usize) -> u64 {
    (u64::from(be32(buf, off)) << 32) | u64::from(be32(buf, off.saturating_add(4)))
}

/// Whether `buf` is a header with the given magic and a correct CRC.
fn header_ok(buf: &[u8], magic: &[u8; 4]) -> bool {
    buf.len() >= HDR && buf[..4] == magic[..] && crc(&buf[..HDR - 4]) == be32(buf, HDR - 4)
}

#[derive(Clone, Copy)]
struct EcHeader {
    version: u8,
    vid_hdr_offset: u32,
    data_offset: u32,
    image_seq: u32,
}

fn parse_ec(buf: &[u8]) -> Option<EcHeader> {
    header_ok(buf, EC_MAGIC).then(|| EcHeader {
        version: buf[4],
        vid_hdr_offset: be32(buf, 16),
        data_offset: be32(buf, 20),
        image_seq: be32(buf, 24),
    })
}

/// What a VID header says about its eraseblock.
#[derive(Clone, Copy)]
struct Claim {
    peb: u64,
    sqnum: u64,
    copy_flag: bool,
    vol_type: u8,
    data_size: u32,
    used_ebs: u32,
    data_pad: u32,
    data_crc: u32,
}

/// Whether a volume can be rewritten in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeKind {
    /// Read-write volume: its size is the reserved eraseblocks, and
    /// unmapped eraseblocks read as `0xff`.
    Dynamic,
    /// Write-once volume: its size is the data written, and every
    /// eraseblock carries a CRC of its data.
    Static,
}

/// One volume of a UBI image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeInfo {
    /// Volume id (the index of its volume table record).
    pub id: u32,
    /// Volume name; non-UTF-8 bytes are replaced.
    pub name: String,
    pub kind: VolumeKind,
    /// Eraseblocks reserved for the volume.
    pub reserved_pebs: u32,
    pub alignment: u32,
    /// Bytes unused at the end of every eraseblock to honour `alignment`.
    pub data_pad: u32,
    /// Usable bytes per logical eraseblock.
    pub leb_size: u32,
    /// Volume size in bytes as exposed by [`Volume`].
    pub size: u64,
    /// Eraseblocks holding data (static volumes; 0 for dynamic ones).
    pub used_ebs: u32,
    /// Logical eraseblocks that are mapped to a physical one.
    pub mapped_lebs: u32,
    /// The volume is to be grown to the free space on first attach.
    pub autoresize: bool,
    /// The data CRC of this static volume is not to be checked on open.
    pub skip_crc_check: bool,
    /// An update of the volume was interrupted; its content is unreliable.
    pub update_marker: bool,
}

/// What the scan of the eraseblocks found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanStats {
    /// Physical eraseblocks in the image.
    pub pebs: u64,
    /// Eraseblocks with a valid VID header.
    pub used: u64,
    /// Eraseblocks with an EC header and no VID header.
    pub free: u64,
    /// Eraseblocks that are entirely `0xff` where the EC header belongs.
    pub erased: u64,
    /// Eraseblocks whose EC or VID header is damaged or inconsistent.
    pub corrupt: u64,
    /// Eraseblocks of internal volumes (fastmap) that were ignored.
    pub internal: u64,
    /// Eraseblocks superseded by a newer copy of the same LEB.
    pub superseded: u64,
}

/// Inputs the image may not supply.
#[derive(Debug, Clone)]
pub struct Options {
    /// Physical eraseblock size; detected from the EC headers when `None`.
    pub peb_size: Option<u32>,
    /// Check the data CRC of static-volume eraseblocks when they are read.
    pub verify_static_crc: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            peb_size: None,
            verify_static_crc: true,
        }
    }
}

#[derive(Clone, Copy)]
struct Leb {
    peb: u64,
    data_size: u32,
    data_crc: u32,
}

/// The eraseblock mapping of a UBI image, without the device it was read
/// from: every read takes the device as a parameter, so one layout can
/// serve a boxed device ([`Ubi`], [`Volume`]) as well as a borrowed one.
pub struct Layout {
    /// Offset of the first eraseblock in the device.
    start: u64,
    peb_size: u64,
    data_offset: u32,
    vid_hdr_offset: u32,
    leb_size: u32,
    version: u8,
    image_seq: u32,
    device_size: u64,
    verify: bool,
    stats: ScanStats,
    volumes: Vec<VolumeInfo>,
    /// LEB number to eraseblock, one map per entry of `volumes`.
    maps: Vec<HashMap<u32, Leb>>,
    /// Static-volume eraseblocks whose data CRC has been checked.
    verified: Mutex<HashSet<(usize, u32)>>,
}

/// Read `buf` at `off` when it lies inside the device.
fn read_inside(dev: &mut dyn BlockDevice, size: u64, off: u64, buf: &mut [u8]) -> Result<bool> {
    match off.checked_add(buf.len() as u64) {
        Some(end) if end <= size => dev.read_at(off, buf).map(|()| true),
        _ => Ok(false),
    }
}

/// Offset of the first valid EC header at or after `from`.
fn find_ec(dev: &mut dyn BlockDevice, size: u64, mut from: u64) -> Result<Option<u64>> {
    let mut buf = vec![0u8; CHUNK];
    while from.saturating_add(HDR as u64) <= size {
        let n = (size - from).min(CHUNK as u64) as usize;
        let chunk = &mut buf[..n];
        dev.read_at(from, chunk)?;
        let mut pos = 0;
        while let Some(i) = chunk
            .get(pos..)
            .and_then(|rest| rest.windows(4).position(|w| w == EC_MAGIC))
        {
            let at = pos + i;
            match chunk.get(at..at + HDR) {
                Some(hdr) if parse_ec(hdr).is_some() => return Ok(Some(from + at as u64)),
                Some(_) => pos = at + 1,
                // The header straddles the chunk: restart the chunk there.
                None => break,
            }
            if pos >= n {
                break;
            }
        }
        if n < CHUNK {
            break;
        }
        // Keep the tail so a header split across two chunks is seen whole.
        from += (CHUNK - (HDR - 1)) as u64;
    }
    Ok(None)
}

fn ec_at(dev: &mut dyn BlockDevice, size: u64, off: u64) -> Result<Option<EcHeader>> {
    let mut hdr = [0u8; HDR];
    Ok(if read_inside(dev, size, off, &mut hdr)? {
        parse_ec(&hdr)
    } else {
        None
    })
}

/// Find the eraseblock size: the smallest distance from the first EC
/// header to a later one at whose multiples EC headers keep appearing.
/// Requiring that rules out headers that are merely volume content (a UBI
/// image stored inside a volume).
fn detect_peb_size(dev: &mut dyn BlockDevice, size: u64, first: u64) -> Result<u64> {
    let mut from = first + 1;
    for _ in 0..GEOMETRY_CANDIDATES {
        let Some(next) = find_ec(dev, size, from)? else {
            break;
        };
        let peb = next - first;
        let probes = ((size - first) / peb)
            .saturating_sub(1)
            .min(GEOMETRY_PROBES);
        let mut hits = 0;
        for k in 1..=probes {
            if ec_at(dev, size, first + k * peb)?.is_some() {
                hits += 1;
            }
        }
        if peb >= 2 * HDR as u64 && hits * 2 >= probes {
            return Ok(peb);
        }
        from = next + 1;
    }
    // A single eraseblock, or nothing consistent: the rest of the device
    // is one eraseblock.
    Ok(size - first)
}

impl Layout {
    /// Scan every eraseblock of `dev` and build the volume mapping.
    pub fn attach(dev: &mut dyn BlockDevice, opts: &Options) -> Result<Self> {
        let size = dev.total_size();
        let first = find_ec(dev, size, 0)?.ok_or_else(|| invalid("no erase-counter header"))?;
        let reference =
            ec_at(dev, size, first)?.ok_or_else(|| invalid("erase-counter header vanished"))?;
        let peb_size = match opts.peb_size {
            Some(0) => return Err(Error::InvalidArgument("ubi: eraseblock size 0".into())),
            Some(p) => u64::from(p),
            None => detect_peb_size(dev, size, first)?,
        };
        let (vid_off, data_off) = (reference.vid_hdr_offset, reference.data_offset);
        if (vid_off as usize) < HDR
            || u64::from(vid_off) + HDR as u64 > u64::from(data_off)
            || u64::from(data_off) >= peb_size
        {
            return Err(invalid(format!(
                "VID header offset {vid_off} and data offset {data_off} do not fit a \
                 {peb_size}-byte eraseblock"
            )));
        }
        let leb_size = u32::try_from(peb_size - u64::from(data_off))
            .map_err(|_| invalid("eraseblock larger than 4 GiB"))?;
        let start = first % peb_size;
        let pebs = (size - start).div_ceil(peb_size);

        let mut stats = ScanStats {
            pebs,
            ..ScanStats::default()
        };
        let geo = Geometry {
            start,
            peb_size,
            data_offset: data_off,
            leb_size,
            device_size: size,
        };
        let mut claims: HashMap<(u32, u32), Claim> = HashMap::new();
        // Both headers in one read when they are close together.
        let span = vid_off as usize + HDR;
        let mut head = vec![0u8; if span <= CHUNK { span } else { HDR }];
        let mut vid = [0u8; HDR];
        for peb in 0..pebs {
            let off = start + peb * peb_size;
            if !read_inside(dev, size, off, &mut head)? {
                // A final eraseblock cut short before its VID header.
                stats.corrupt += 1;
                continue;
            }
            let ec_raw = &head[..HDR];
            match parse_ec(ec_raw) {
                Some(ec) if ec.vid_hdr_offset != vid_off || ec.data_offset != data_off => {
                    stats.corrupt += 1;
                    continue;
                }
                Some(_) => {}
                None if ec_raw.iter().all(|&b| b == 0xff) => {
                    stats.erased += 1;
                    continue;
                }
                // A damaged EC header does not make the data unusable.
                None => {}
            }
            if head.len() == span {
                vid.copy_from_slice(&head[vid_off as usize..]);
            } else if !read_inside(dev, size, off + u64::from(vid_off), &mut vid)? {
                stats.corrupt += 1;
                continue;
            }
            if !header_ok(&vid, VID_MAGIC) {
                if vid.iter().all(|&b| b == 0xff) && parse_ec(ec_raw).is_some() {
                    stats.free += 1;
                } else {
                    stats.corrupt += 1;
                }
                continue;
            }
            let claim = Claim {
                peb,
                vol_type: vid[5],
                copy_flag: vid[6] != 0,
                data_size: be32(&vid, 20),
                used_ebs: be32(&vid, 24),
                data_pad: be32(&vid, 28),
                data_crc: be32(&vid, 32),
                sqnum: be64(&vid, 40),
            };
            let (vol_id, lnum) = (be32(&vid, 8), be32(&vid, 12));
            if vol_id > INTERNAL_VOL_START {
                stats.internal += 1;
                continue;
            }
            if claim.vol_type != VID_DYNAMIC && claim.vol_type != VID_STATIC {
                stats.corrupt += 1;
                continue;
            }
            stats.used += 1;
            match claims.get(&(vol_id, lnum)).copied() {
                None => {
                    claims.insert((vol_id, lnum), claim);
                }
                Some(old) => {
                    stats.superseded += 1;
                    if geo.newer_wins(dev, &old, &claim)? {
                        claims.insert((vol_id, lnum), claim);
                    }
                }
            }
        }

        let mut volumes = match geo.volume_table(dev, &claims)? {
            Some(v) => v,
            None => volumes_from_claims(&claims, leb_size),
        };
        volumes.sort_by_key(|v| v.id);
        let mut maps: Vec<HashMap<u32, Leb>> = volumes.iter().map(|_| HashMap::new()).collect();
        // The newest eraseblock of each static volume names its length.
        let mut newest: Vec<Option<Claim>> = vec![None; volumes.len()];
        for (&(vol_id, lnum), claim) in &claims {
            let Ok(i) = volumes.binary_search_by_key(&vol_id, |v| v.id) else {
                continue;
            };
            if lnum >= volumes[i].reserved_pebs {
                continue;
            }
            maps[i].insert(
                lnum,
                Leb {
                    peb: claim.peb,
                    data_size: claim.data_size,
                    data_crc: claim.data_crc,
                },
            );
            if newest[i].is_none_or(|n| n.sqnum < claim.sqnum) {
                newest[i] = Some(*claim);
            }
        }
        for (i, v) in volumes.iter_mut().enumerate() {
            v.mapped_lebs = maps[i].len() as u32;
            let leb = u64::from(v.leb_size);
            v.size = match v.kind {
                VolumeKind::Dynamic => u64::from(v.reserved_pebs) * leb,
                VolumeKind::Static => {
                    v.used_ebs = newest[i].map_or(0, |c| c.used_ebs).min(v.reserved_pebs);
                    match v.used_ebs.checked_sub(1) {
                        None => 0,
                        Some(last) => {
                            let tail = maps[i]
                                .get(&last)
                                .map_or(leb, |l| u64::from(l.data_size).min(leb));
                            u64::from(last) * leb + tail
                        }
                    }
                }
            };
        }
        Ok(Self {
            start,
            peb_size,
            data_offset: data_off,
            vid_hdr_offset: vid_off,
            leb_size,
            version: reference.version,
            image_seq: reference.image_seq,
            device_size: size,
            verify: opts.verify_static_crc,
            stats,
            volumes,
            maps,
            verified: Mutex::new(HashSet::new()),
        })
    }

    /// The volumes of the image, by ascending id.
    pub fn volumes(&self) -> &[VolumeInfo] {
        &self.volumes
    }

    /// Physical eraseblock size in bytes.
    pub fn peb_size(&self) -> u64 {
        self.peb_size
    }

    /// Bytes of an eraseblock available to volumes (before alignment
    /// padding).
    pub fn leb_size(&self) -> u32 {
        self.leb_size
    }

    /// Offset of the VID header inside an eraseblock; smaller than the
    /// minimum I/O unit on NAND with sub-pages.
    pub fn vid_hdr_offset(&self) -> u32 {
        self.vid_hdr_offset
    }

    /// Offset of the volume data inside an eraseblock.
    pub fn data_offset(&self) -> u32 {
        self.data_offset
    }

    /// Offset of the first eraseblock in the device.
    pub fn start_offset(&self) -> u64 {
        self.start
    }

    /// UBI format version of the EC headers.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Image sequence number of the EC headers.
    pub fn image_seq(&self) -> u32 {
        self.image_seq
    }

    /// Eraseblock counts of the scan.
    pub fn stats(&self) -> ScanStats {
        self.stats
    }

    /// Index into [`Self::volumes`] of the volume with this id.
    pub fn index_of(&self, id: u32) -> Option<usize> {
        self.volumes.binary_search_by_key(&id, |v| v.id).ok()
    }

    fn geometry(&self) -> Geometry {
        Geometry {
            start: self.start,
            peb_size: self.peb_size,
            data_offset: self.data_offset,
            leb_size: self.leb_size,
            device_size: self.device_size,
        }
    }

    /// Read `buf` at `offset` of the volume at `index` of
    /// [`Self::volumes`], from the device the layout was attached to.
    pub fn read_volume(
        &self,
        dev: &mut dyn BlockDevice,
        index: usize,
        mut offset: u64,
        mut buf: &mut [u8],
    ) -> Result<()> {
        let (Some(vol), Some(map)) = (self.volumes.get(index), self.maps.get(index)) else {
            return Err(Error::InvalidArgument("ubi: no such volume".into()));
        };
        let len = buf.len() as u64;
        if offset.checked_add(len).is_none_or(|end| end > vol.size) {
            return Err(Error::OutOfBounds {
                offset,
                len,
                size: vol.size,
            });
        }
        let leb = u64::from(vol.leb_size);
        let geo = self.geometry();
        while !buf.is_empty() {
            let lnum = offset / leb;
            let within = offset % leb;
            let n = (leb - within).min(buf.len() as u64) as usize;
            let (chunk, rest) = buf.split_at_mut(n);
            let mapped = u32::try_from(lnum).ok().and_then(|l| map.get(&l).copied());
            match (mapped, vol.kind) {
                (None, VolumeKind::Dynamic) => chunk.fill(0xff),
                (None, VolumeKind::Static) => {
                    return Err(invalid(format!(
                        "eraseblock {lnum} of static volume {} is missing",
                        vol.id
                    )));
                }
                (Some(l), VolumeKind::Dynamic) => geo.read_data(dev, l.peb, within, chunk)?,
                (Some(l), VolumeKind::Static) => {
                    if self.verify && !vol.skip_crc_check {
                        self.verify_static(dev, &geo, index, lnum as u32, &l)?;
                    }
                    // Past the data written the eraseblock is unused.
                    let have = u64::from(l.data_size).min(leb).saturating_sub(within);
                    let have = have.min(n as u64) as usize;
                    let (data, pad) = chunk.split_at_mut(have);
                    geo.read_data(dev, l.peb, within, data)?;
                    pad.fill(0xff);
                }
            }
            offset += n as u64;
            buf = rest;
        }
        Ok(())
    }

    fn verify_static(
        &self,
        dev: &mut dyn BlockDevice,
        geo: &Geometry,
        index: usize,
        lnum: u32,
        leb: &Leb,
    ) -> Result<()> {
        let poisoned = |_| invalid("volume state lock poisoned");
        if self
            .verified
            .lock()
            .map_err(poisoned)?
            .contains(&(index, lnum))
        {
            return Ok(());
        }
        if geo.data_crc(dev, leb.peb, leb.data_size)? != Some(leb.data_crc) {
            return Err(invalid(format!(
                "data CRC mismatch in eraseblock {lnum} of a static volume"
            )));
        }
        self.verified
            .lock()
            .map_err(poisoned)?
            .insert((index, lnum));
        Ok(())
    }
}

/// The numbers needed to turn an eraseblock number into a device offset.
#[derive(Clone, Copy)]
struct Geometry {
    start: u64,
    peb_size: u64,
    data_offset: u32,
    leb_size: u32,
    device_size: u64,
}

impl Geometry {
    /// Read `buf` at `within` of the data area of eraseblock `peb`.
    fn read_data(
        &self,
        dev: &mut dyn BlockDevice,
        peb: u64,
        within: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        let off = peb
            .checked_mul(self.peb_size)
            .and_then(|o| o.checked_add(self.start))
            .and_then(|o| o.checked_add(u64::from(self.data_offset)))
            .and_then(|o| o.checked_add(within));
        match off {
            Some(off)
                if within + buf.len() as u64 <= u64::from(self.leb_size)
                    && read_inside(dev, self.device_size, off, buf)? =>
            {
                Ok(())
            }
            _ => Err(invalid(format!(
                "eraseblock {peb} extends past the end of the image"
            ))),
        }
    }

    /// CRC of the first `len` data bytes of `peb`; `None` when they do
    /// not fit the eraseblock or the device.
    fn data_crc(&self, dev: &mut dyn BlockDevice, peb: u64, len: u32) -> Result<Option<u32>> {
        if len > self.leb_size {
            return Ok(None);
        }
        let mut buf = vec![0u8; CHUNK.min(len as usize)];
        let (mut done, mut sum) = (0u64, 0u32);
        while done < u64::from(len) {
            let n = (u64::from(len) - done).min(CHUNK as u64) as usize;
            if self.read_data(dev, peb, done, &mut buf[..n]).is_err() {
                return Ok(None);
            }
            sum = crate::crc::crc32_append(sum, &buf[..n]);
            done += n as u64;
        }
        Ok(Some(!sum))
    }

    /// Whether `new` (found later in the scan) replaces `old` as the
    /// eraseblock of a LEB: the higher sequence number wins, except that
    /// a wear-levelling copy only counts once its data is complete.
    fn newer_wins(&self, dev: &mut dyn BlockDevice, old: &Claim, new: &Claim) -> Result<bool> {
        let new_is_newer = new.sqnum > old.sqnum;
        let newer = if new_is_newer { new } else { old };
        let intact = !newer.copy_flag
            || self.data_crc(dev, newer.peb, newer.data_size)? == Some(newer.data_crc);
        Ok(new_is_newer == intact)
    }

    /// Read the volume table from the layout volume. `None` when the
    /// image has no usable copy.
    fn volume_table(
        &self,
        dev: &mut dyn BlockDevice,
        claims: &HashMap<(u32, u32), Claim>,
    ) -> Result<Option<Vec<VolumeInfo>>> {
        let slots = (self.leb_size as usize / VTBL_RECORD).min(MAX_VOLUMES);
        let mut copies: Vec<Vec<Option<Vec<u8>>>> = Vec::new();
        for lnum in 0..2 {
            let Some(claim) = claims.get(&(LAYOUT_VOLUME_ID, lnum)) else {
                continue;
            };
            let mut raw = vec![0u8; slots * VTBL_RECORD];
            if self.read_data(dev, claim.peb, 0, &mut raw).is_err() {
                continue;
            }
            copies.push(
                raw.chunks_exact(VTBL_RECORD)
                    .map(|r| {
                        (crc(&r[..VTBL_RECORD - 4]) == be32(r, VTBL_RECORD - 4)).then(|| r.to_vec())
                    })
                    .collect(),
            );
        }
        if copies.is_empty() {
            return Ok(None);
        }
        // A copy without a damaged record is taken whole; otherwise each
        // record comes from whichever copy still has it.
        let whole = copies.iter().position(|c| c.iter().all(Option::is_some));
        let mut volumes = Vec::new();
        for slot in 0..slots {
            let record = match whole {
                Some(c) => copies[c][slot].as_deref(),
                None => copies.iter().find_map(|c| c[slot].as_deref()),
            };
            let Some(r) = record else { continue };
            let reserved_pebs = be32(r, 0);
            let data_pad = be32(r, 8);
            let name_len = usize::from(u16::from_be_bytes([r[14], r[15]]));
            let kind = match r[12] {
                VID_DYNAMIC => VolumeKind::Dynamic,
                VID_STATIC => VolumeKind::Static,
                _ => continue,
            };
            if reserved_pebs == 0 || data_pad >= self.leb_size || name_len > VOL_NAME_MAX {
                continue;
            }
            let flags = r[144];
            volumes.push(VolumeInfo {
                id: slot as u32,
                name: String::from_utf8_lossy(&r[16..16 + name_len]).into_owned(),
                kind,
                reserved_pebs,
                alignment: be32(r, 4).max(1),
                data_pad,
                leb_size: self.leb_size - data_pad,
                size: 0,
                used_ebs: 0,
                mapped_lebs: 0,
                autoresize: flags & FLAG_AUTORESIZE != 0,
                skip_crc_check: flags & FLAG_SKIP_CRC_CHECK != 0,
                update_marker: r[13] != 0,
            });
        }
        Ok(Some(volumes))
    }
}

/// Volumes as the VID headers alone describe them, for an image whose
/// volume table is lost: ids, types and extents survive, names do not.
fn volumes_from_claims(claims: &HashMap<(u32, u32), Claim>, leb_size: u32) -> Vec<VolumeInfo> {
    let mut found: HashMap<u32, VolumeInfo> = HashMap::new();
    for (&(id, lnum), claim) in claims {
        if id >= INTERNAL_VOL_START || claim.data_pad >= leb_size {
            continue;
        }
        let v = found.entry(id).or_insert_with(|| VolumeInfo {
            id,
            name: format!("volume-{id}"),
            kind: if claim.vol_type == VID_STATIC {
                VolumeKind::Static
            } else {
                VolumeKind::Dynamic
            },
            reserved_pebs: 0,
            alignment: 1,
            data_pad: claim.data_pad,
            leb_size: leb_size - claim.data_pad,
            size: 0,
            used_ebs: 0,
            mapped_lebs: 0,
            autoresize: false,
            skip_crc_check: false,
            update_marker: false,
        });
        v.reserved_pebs = v.reserved_pebs.max(lnum.saturating_add(1));
    }
    found.into_values().collect()
}

/// Whether the device looks like a UBI image: an EC header at offset 0,
/// or, when the first eraseblock is erased, at a power-of-two eraseblock
/// size.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let size = dev.total_size();
    let mut hdr = [0u8; HDR];
    if !read_inside(dev, size, 0, &mut hdr)? {
        return Ok(false);
    }
    if parse_ec(&hdr).is_some() {
        return Ok(true);
    }
    if hdr.iter().any(|&b| b != 0xff) {
        return Ok(false);
    }
    for shift in 9..=24 {
        if ec_at(dev, size, 1 << shift)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Open the lowest-numbered volume of a UBI image. Use [`Ubi`] to list
/// the volumes and open any of them.
pub fn open(dev: Box<dyn BlockDevice>) -> Result<Volume> {
    let ubi = Ubi::open(dev)?;
    let first = ubi
        .volumes()
        .first()
        .map(|v| v.id)
        .ok_or_else(|| invalid("the image has no volumes"))?;
    ubi.volume(first)
}

type SharedDevice = Arc<Mutex<Box<dyn BlockDevice>>>;

/// An attached UBI image.
pub struct Ubi {
    dev: SharedDevice,
    layout: Arc<Layout>,
}

impl Ubi {
    /// Attach a UBI image, detecting its eraseblock size.
    pub fn open(dev: Box<dyn BlockDevice>) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Attach a UBI image with explicit [`Options`].
    pub fn open_with(mut dev: Box<dyn BlockDevice>, opts: Options) -> Result<Self> {
        let layout = Layout::attach(dev.as_mut(), &opts)?;
        Ok(Self {
            dev: Arc::new(Mutex::new(dev)),
            layout: Arc::new(layout),
        })
    }

    /// The volumes of the image, by ascending id.
    pub fn volumes(&self) -> &[VolumeInfo] {
        self.layout.volumes()
    }

    /// The eraseblock mapping and geometry.
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Open the volume with this id as a read-only block device. Any
    /// number of volumes may be open at once; they share the image.
    pub fn volume(&self, id: u32) -> Result<Volume> {
        let index = self
            .layout
            .index_of(id)
            .ok_or_else(|| Error::InvalidArgument(format!("ubi: no volume with id {id}")))?;
        Ok(Volume {
            dev: Arc::clone(&self.dev),
            layout: Arc::clone(&self.layout),
            index,
            cursor: 0,
        })
    }

    /// Open the volume with this name.
    pub fn volume_by_name(&self, name: &str) -> Result<Volume> {
        let id = self
            .volumes()
            .iter()
            .find(|v| v.name == name)
            .map(|v| v.id)
            .ok_or_else(|| Error::InvalidArgument(format!("ubi: no volume named {name:?}")))?;
        self.volume(id)
    }
}

/// One UBI volume as a read-only block device.
pub struct Volume {
    dev: SharedDevice,
    layout: Arc<Layout>,
    index: usize,
    cursor: u64,
}

impl Volume {
    /// The volume's table entry.
    pub fn info(&self) -> &VolumeInfo {
        // `index` was produced by `Layout::index_of`.
        &self.layout.volumes[self.index]
    }
}

impl BlockDevice for Volume {
    fn block_size(&self) -> u32 {
        SECTOR
    }

    fn total_size(&self) -> u64 {
        self.info().size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut dev = self
            .dev
            .lock()
            .map_err(|_| invalid("device lock poisoned"))?;
        self.layout
            .read_volume(dev.as_mut(), self.index, offset, buf)
    }
}

impl Read for Volume {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self
            .total_size()
            .saturating_sub(self.cursor)
            .min(buf.len() as u64) as usize;
        if n != 0 {
            self.read_at(self.cursor, &mut buf[..n])
                .map_err(io::Error::other)?;
            self.cursor += n as u64;
        }
        Ok(n)
    }
}

impl Seek for Volume {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.cursor = match pos {
            SeekFrom::Start(pos) => Some(pos),
            SeekFrom::Current(n) => self.cursor.checked_add_signed(n),
            SeekFrom::End(n) => self.total_size().checked_add_signed(n),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid seek"))?;
        Ok(self.cursor)
    }
}

impl Write for Volume {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only UBI volume",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
