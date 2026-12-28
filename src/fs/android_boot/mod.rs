//! Read Android boot images: `boot`/`recovery` (`ANDROID!`, header versions
//! 0-4, including `init_boot` and the legacy device-tree variants) and
//! `vendor_boot` (`VNDRBOOT`, versions 3 and 4).
//!
//! Layouts follow AOSP `system/tools/mkbootimg/include/bootimg/bootimg.h`.
//! Every field is little-endian and every section starts on a page boundary.
//!
//! ```text
//! v0-v2  header | kernel | ramdisk | second | recovery dtbo (v1+) | dtb (v2)
//!        legacy: the word at offset 40 is a device-tree size instead of a
//!        header version, and a `dt` blob (QCDT, DTBH, raw FDT) follows `second`
//! v3-v4  header | kernel | ramdisk | boot signature (v4), 4096-byte pages
//! vendor header | vendor ramdisk | dtb | ramdisk table (v4) | bootconfig (v4)
//! ```
//!
//! The sections are exposed as files in a flat root directory (`kernel`,
//! `ramdisk`, `second`, `recovery_dtbo`, `dtb`, `dt`, `boot_signature`,
//! `vendor_ramdisk`, `vendor_ramdiskNN`, `bootconfig`, `vbmeta`); empty
//! sections are not listed. An AVB footer at the end of the partition and a
//! vbmeta blob appended after the image are tolerated and exposed through
//! [`AndroidBoot::avb`]. No signature is verified.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(AndroidBoot, "android-boot");

const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const VENDOR_MAGIC: &[u8; 8] = b"VNDRBOOT";
/// Fixed page size of version 3 and 4 boot images.
const V3_PAGE: u64 = 4096;
/// Largest page size accepted (mkbootimg offers up to 16384).
const MAX_PAGE: u32 = 1 << 24;
/// Bytes of a version 0 header; later versions append fields.
const V0_HEADER: usize = 1632;
const V1_HEADER: usize = 1648;
const V2_HEADER: usize = 1660;
const V3_HEADER: usize = 1580;
const V4_HEADER: usize = 1584;
const VENDOR_V3_HEADER: usize = 2112;
const VENDOR_V4_HEADER: usize = 2128;
/// Size of a version 4 vendor ramdisk table entry.
const TABLE_ENTRY: usize = 108;
/// Most vendor ramdisk fragments accepted.
const MAX_FRAGMENTS: u32 = 4096;
const AVB_FOOTER: u64 = 64;
const AVB_HEADER: usize = 256;
/// Largest vbmeta blob loaded for descriptor parsing.
const MAX_VBMETA: u64 = 1 << 20;
/// Most AVB descriptors parsed.
const MAX_DESCRIPTORS: usize = 4096;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("android-boot: {reason}"))
}

fn le32(buf: &[u8], off: usize) -> u32 {
    let mut w = [0; 4];
    if let Some(src) = off.checked_add(4).and_then(|end| buf.get(off..end)) {
        w.copy_from_slice(src);
    }
    u32::from_le_bytes(w)
}

fn le64(buf: &[u8], off: usize) -> u64 {
    u64::from(le32(buf, off)) | (u64::from(le32(buf, off.saturating_add(4))) << 32)
}

fn be32(buf: &[u8], off: usize) -> u32 {
    le32(buf, off).swap_bytes()
}

fn be64(buf: &[u8], off: usize) -> u64 {
    le64(buf, off).swap_bytes()
}

/// A NUL-terminated (or full-width) string field.
fn cstr(buf: &[u8], off: usize, len: usize) -> String {
    let field = off
        .checked_add(len)
        .and_then(|end| buf.get(off..end))
        .unwrap_or(&[]);
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// Location of one section inside the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Section {
    /// Byte offset from the start of the image.
    pub offset: u64,
    /// Size in bytes; 0 when the section is absent.
    pub size: u64,
}

/// Decoded `os_version` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    /// Security patch level year (four digits) and month.
    pub patch_year: u32,
    pub patch_month: u32,
}

impl OsVersion {
    /// Decode the packed field; `None` when it is zero (not set).
    pub fn decode(raw: u32) -> Option<Self> {
        if raw == 0 {
            return None;
        }
        let (version, level) = (raw >> 11, raw & 0x7ff);
        Some(Self {
            major: (version >> 14) & 0x7f,
            minor: (version >> 7) & 0x7f,
            patch: version & 0x7f,
            patch_year: (level >> 4) + 2000,
            patch_month: level & 0xf,
        })
    }
}

/// Container of a legacy device-tree (`dt`) section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtKind {
    /// Qualcomm `QCDT` table.
    Qcdt,
    /// Samsung `DTBH` table.
    Dtbh,
    /// A flattened device tree (or several, concatenated).
    Fdt,
    /// Anything else.
    Unknown,
}

/// Header of a `boot`, `recovery` or `init_boot` image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootHeader {
    /// 0 to 4. Legacy device-tree images report 0.
    pub header_version: u32,
    /// Header bytes as recorded (v1+) or implied by the version.
    pub header_size: u32,
    pub page_size: u32,
    pub kernel: Section,
    pub ramdisk: Section,
    /// Second-stage bootloader (v0-v2).
    pub second: Section,
    /// Recovery DTBO/ACPIO (v1, v2).
    pub recovery_dtbo: Section,
    /// Device tree blob (v2).
    pub dtb: Section,
    /// Legacy device-tree section (pre-versioning images only).
    pub dt: Section,
    /// Container of the legacy `dt` section, when one is present.
    pub dt_kind: Option<DtKind>,
    /// Boot signature (v4).
    pub signature: Section,
    /// Load addresses; 0 in v3+ images, which do not store them.
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub second_addr: u32,
    pub tags_addr: u32,
    pub dtb_addr: u64,
    /// The stored `recovery_dtbo_offset` field (v1, v2).
    pub recovery_dtbo_offset: u64,
    /// Raw packed OS version and patch level.
    pub os_version_raw: u32,
    pub os_version: Option<OsVersion>,
    /// Product name (v0-v2).
    pub name: String,
    /// Kernel command line (the 512-byte field in v0-v2, 1536 in v3+).
    pub cmdline: String,
    /// Continuation of the command line (v0-v2).
    pub extra_cmdline: String,
    /// Image id: SHA-1 or SHA-256 over the sections (v0-v2).
    pub id: [u8; 32],
}

impl BootHeader {
    /// `cmdline` followed by `extra_cmdline`, as the bootloader passes it.
    pub fn full_cmdline(&self) -> String {
        let mut s = self.cmdline.clone();
        s.push_str(&self.extra_cmdline);
        s
    }

    /// Whether this is an `init_boot` image: v3+ without a kernel.
    pub fn is_init_boot(&self) -> bool {
        self.header_version >= 3 && self.kernel.size == 0 && self.ramdisk.size != 0
    }
}

/// Type of a vendor ramdisk fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RamdiskType {
    None,
    Platform,
    Recovery,
    Dlkm,
    Other(u32),
}

/// One vendor ramdisk table entry (vendor_boot v4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorRamdisk {
    /// Location inside the image (already rebased from the stored offset).
    pub section: Section,
    pub ramdisk_type: RamdiskType,
    pub name: String,
    /// Hardware identifiers the fragment applies to.
    pub board_id: [u32; 16],
}

/// Header of a `vendor_boot` image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorBootHeader {
    /// 3 or 4.
    pub header_version: u32,
    pub header_size: u32,
    pub page_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub tags_addr: u32,
    pub dtb_addr: u64,
    /// All vendor ramdisk fragments, concatenated.
    pub vendor_ramdisk: Section,
    pub dtb: Section,
    /// Raw vendor ramdisk table (v4).
    pub ramdisk_table: Section,
    /// Size of one table entry as recorded (v4).
    pub ramdisk_table_entry_size: u32,
    /// Decoded table (v4); empty for v3.
    pub ramdisks: Vec<VendorRamdisk>,
    /// Bootconfig text (v4).
    pub bootconfig: Section,
    pub cmdline: String,
    pub name: String,
}

/// The typed header of an opened image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Header {
    Boot(BootHeader),
    VendorBoot(VendorBootHeader),
}

/// AVB footer (`AVBf`) found in the last 64 bytes of the partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvbFooter {
    pub version_major: u32,
    pub version_minor: u32,
    /// Size of the image before the footer was added.
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

/// One descriptor of a vbmeta blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvbDescriptor {
    Property {
        key: String,
        value: Vec<u8>,
    },
    Hash {
        image_size: u64,
        hash_algorithm: String,
        partition_name: String,
        salt: Vec<u8>,
        digest: Vec<u8>,
        flags: u32,
    },
    /// Any other descriptor: its tag and body.
    Other {
        tag: u64,
        data: Vec<u8>,
    },
}

/// A vbmeta blob (`AVB0`): the appended one, or the v4 boot signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vbmeta {
    /// Where the blob sits in the image.
    pub section: Section,
    pub required_libavb_version: (u32, u32),
    pub authentication_data_block_size: u64,
    pub auxiliary_data_block_size: u64,
    /// 0 is `NONE`; 1-3 are SHA256_RSA2048/4096/8192, 4-6 the SHA512 ones.
    pub algorithm_type: u32,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: String,
    /// Offsets are relative to the authentication block.
    pub hash: Section,
    pub signature: Section,
    /// Offsets are relative to the auxiliary block.
    pub public_key: Section,
    pub public_key_metadata: Section,
    pub descriptors: Vec<AvbDescriptor>,
}

/// AVB data attached to an image.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Avb {
    /// Footer at the end of the partition.
    pub footer: Option<AvbFooter>,
    /// The vbmeta blob the footer points at, or one found directly after
    /// the image.
    pub vbmeta: Option<Vbmeta>,
    /// The v4 boot signature, when it is a vbmeta blob.
    pub boot_signature: Option<Vbmeta>,
}

struct Item {
    name: String,
    section: Section,
}

/// A resolved path: the root directory or one section file.
pub struct Node {
    pub attrs: FileAttrs,
    section: Section,
}

/// An opened Android boot or vendor boot image.
pub struct AndroidBoot {
    header: Header,
    avb: Avb,
    items: Vec<Item>,
    /// End of the last section, rounded up to a page.
    image_size: u64,
    page_size: u32,
}

/// Whether the device starts with a boot or vendor boot magic.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < V3_HEADER as u64 {
        return Ok(false);
    }
    let mut magic = [0; 8];
    dev.read_at(0, &mut magic)?;
    Ok(&magic == BOOT_MAGIC || &magic == VENDOR_MAGIC)
}

/// Open a boot image; see [`AndroidBoot::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<AndroidBoot> {
    AndroidBoot::open(dev)
}

/// Lays sections out one after another on page boundaries.
struct Layout {
    page: u64,
    pos: u64,
    total: u64,
}

impl Layout {
    fn skip(&mut self, bytes: u64) -> Result<u64> {
        let start = self.pos;
        let padded = bytes
            .checked_next_multiple_of(self.page)
            .ok_or_else(|| invalid("section size overflow"))?;
        self.pos = start
            .checked_add(padded)
            .ok_or_else(|| invalid("section offset overflow"))?;
        Ok(start)
    }

    fn section(&mut self, size: u64) -> Result<Section> {
        let offset = self.skip(size)?;
        if size > self.total.saturating_sub(offset) {
            return Err(invalid("section extends past the end of the image"));
        }
        Ok(Section { offset, size })
    }
}

fn read_header(dev: &mut dyn BlockDevice, total: u64, want: usize) -> Result<Vec<u8>> {
    if (want as u64) > total {
        return Err(invalid("truncated header"));
    }
    let mut buf = vec![0; want];
    dev.read_at(0, &mut buf)?;
    Ok(buf)
}

fn parse_boot(dev: &mut dyn BlockDevice, total: u64) -> Result<(BootHeader, u64)> {
    let head = read_header(dev, total, V3_HEADER)?;
    let word40 = le32(&head, 40);
    if word40 == 3 || word40 == 4 {
        let want = if word40 == 4 { V4_HEADER } else { V3_HEADER };
        let b = read_header(dev, total, want)?;
        let mut lay = Layout {
            page: V3_PAGE,
            pos: 0,
            total,
        };
        lay.skip(want as u64)?;
        let kernel = lay.section(u64::from(le32(&b, 8)))?;
        let ramdisk = lay.section(u64::from(le32(&b, 12)))?;
        let signature = if word40 == 4 {
            lay.section(u64::from(le32(&b, 1580)))?
        } else {
            Section::default()
        };
        let os = le32(&b, 16);
        let h = BootHeader {
            header_version: word40,
            header_size: le32(&b, 20),
            page_size: V3_PAGE as u32,
            kernel,
            ramdisk,
            second: Section::default(),
            recovery_dtbo: Section::default(),
            dtb: Section::default(),
            dt: Section::default(),
            dt_kind: None,
            signature,
            kernel_addr: 0,
            ramdisk_addr: 0,
            second_addr: 0,
            tags_addr: 0,
            dtb_addr: 0,
            recovery_dtbo_offset: 0,
            os_version_raw: os,
            os_version: OsVersion::decode(os),
            name: String::new(),
            cmdline: cstr(&b, 44, 1536),
            extra_cmdline: String::new(),
            id: [0; 32],
        };
        return Ok((h, lay.pos));
    }

    // Versions 0-2. Before header versioning the word at offset 40 was
    // unused, and Qualcomm-derived bootloaders stored a device-tree size
    // there; any value that is not a known version is such a size.
    let (version, dt_size) = if word40 <= 2 {
        (word40, 0)
    } else {
        (0, word40)
    };
    let want = match version {
        0 => V0_HEADER,
        1 => V1_HEADER,
        _ => V2_HEADER,
    };
    let b = read_header(dev, total, want)?;
    let page_size = le32(&b, 36);
    if page_size == 0 || page_size > MAX_PAGE {
        return Err(invalid("invalid page size"));
    }
    let mut lay = Layout {
        page: u64::from(page_size),
        pos: 0,
        total,
    };
    lay.skip(want as u64)?;
    let kernel = lay.section(u64::from(le32(&b, 8)))?;
    let ramdisk = lay.section(u64::from(le32(&b, 16)))?;
    let second = lay.section(u64::from(le32(&b, 24)))?;
    let recovery_dtbo = if version >= 1 {
        lay.section(u64::from(le32(&b, 1632)))?
    } else {
        Section::default()
    };
    let dtb = if version >= 2 {
        lay.section(u64::from(le32(&b, 1648)))?
    } else {
        Section::default()
    };
    let dt = lay.section(u64::from(dt_size))?;
    let dt_kind = if dt.size >= 4 {
        let mut m = [0; 4];
        dev.read_at(dt.offset, &mut m)?;
        Some(match &m {
            b"QCDT" => DtKind::Qcdt,
            b"DTBH" => DtKind::Dtbh,
            [0xd0, 0x0d, 0xfe, 0xed] => DtKind::Fdt,
            _ => DtKind::Unknown,
        })
    } else if dt.size > 0 {
        Some(DtKind::Unknown)
    } else {
        None
    };
    let mut id = [0; 32];
    if let Some(src) = b.get(576..608) {
        id.copy_from_slice(src);
    }
    let os = le32(&b, 44);
    let h = BootHeader {
        header_version: version,
        header_size: if version >= 1 {
            le32(&b, 1644)
        } else {
            V0_HEADER as u32
        },
        page_size,
        kernel,
        ramdisk,
        second,
        recovery_dtbo,
        dtb,
        dt,
        dt_kind,
        signature: Section::default(),
        kernel_addr: le32(&b, 12),
        ramdisk_addr: le32(&b, 20),
        second_addr: le32(&b, 28),
        tags_addr: le32(&b, 32),
        dtb_addr: if version >= 2 { le64(&b, 1652) } else { 0 },
        recovery_dtbo_offset: if version >= 1 { le64(&b, 1636) } else { 0 },
        os_version_raw: os,
        os_version: OsVersion::decode(os),
        name: cstr(&b, 48, 16),
        cmdline: cstr(&b, 64, 512),
        extra_cmdline: cstr(&b, 608, 1024),
        id,
    };
    Ok((h, lay.pos))
}

fn parse_vendor(dev: &mut dyn BlockDevice, total: u64) -> Result<(VendorBootHeader, u64)> {
    let head = read_header(dev, total, VENDOR_V3_HEADER)?;
    let version = le32(&head, 8);
    let want = match version {
        3 => VENDOR_V3_HEADER,
        4 => VENDOR_V4_HEADER,
        _ => {
            return Err(Error::Unsupported(format!(
                "android-boot: vendor boot header version {version}"
            )));
        }
    };
    let b = read_header(dev, total, want)?;
    let page_size = le32(&b, 12);
    if page_size == 0 || page_size > MAX_PAGE {
        return Err(invalid("invalid page size"));
    }
    let mut lay = Layout {
        page: u64::from(page_size),
        pos: 0,
        total,
    };
    lay.skip(want as u64)?;
    let vendor_ramdisk = lay.section(u64::from(le32(&b, 24)))?;
    let dtb = lay.section(u64::from(le32(&b, 2100)))?;
    let (mut table, mut bootconfig) = (Section::default(), Section::default());
    let (mut entry_size, mut ramdisks) = (0, Vec::new());
    if version == 4 {
        table = lay.section(u64::from(le32(&b, 2112)))?;
        let count = le32(&b, 2116);
        entry_size = le32(&b, 2120);
        bootconfig = lay.section(u64::from(le32(&b, 2124)))?;
        if count > 0 {
            if (entry_size as usize) < TABLE_ENTRY || count > MAX_FRAGMENTS {
                return Err(invalid("invalid vendor ramdisk table geometry"));
            }
            if u64::from(count) * u64::from(entry_size) > table.size {
                return Err(invalid("vendor ramdisk table is too small"));
            }
            // Bounded: count <= 4096 and the table lies inside the device.
            let mut raw = vec![0; count as usize * entry_size as usize];
            dev.read_at(table.offset, &mut raw)?;
            for e in raw.chunks_exact(entry_size as usize) {
                let (size, off) = (u64::from(le32(e, 0)), u64::from(le32(e, 4)));
                if off
                    .checked_add(size)
                    .is_none_or(|end| end > vendor_ramdisk.size)
                {
                    return Err(invalid("vendor ramdisk fragment out of range"));
                }
                let mut board_id = [0; 16];
                for (i, w) in board_id.iter_mut().enumerate() {
                    *w = le32(e, 44 + i * 4);
                }
                ramdisks.push(VendorRamdisk {
                    section: Section {
                        offset: vendor_ramdisk.offset + off,
                        size,
                    },
                    ramdisk_type: match le32(e, 8) {
                        0 => RamdiskType::None,
                        1 => RamdiskType::Platform,
                        2 => RamdiskType::Recovery,
                        3 => RamdiskType::Dlkm,
                        t => RamdiskType::Other(t),
                    },
                    name: cstr(e, 12, 32),
                    board_id,
                });
            }
        }
    }
    let h = VendorBootHeader {
        header_version: version,
        header_size: le32(&b, 2096),
        page_size,
        kernel_addr: le32(&b, 16),
        ramdisk_addr: le32(&b, 20),
        tags_addr: le32(&b, 2076),
        dtb_addr: le64(&b, 2104),
        vendor_ramdisk,
        dtb,
        ramdisk_table: table,
        ramdisk_table_entry_size: entry_size,
        ramdisks,
        bootconfig,
        cmdline: cstr(&b, 28, 2048),
        name: cstr(&b, 2080, 16),
    };
    Ok((h, lay.pos))
}

/// Parse a vbmeta blob at `section`; `None` when it is not one.
fn parse_vbmeta(dev: &mut dyn BlockDevice, total: u64, section: Section) -> Result<Option<Vbmeta>> {
    if section.size < AVB_HEADER as u64
        || section
            .offset
            .checked_add(section.size)
            .is_none_or(|end| end > total)
    {
        return Ok(None);
    }
    let mut h = [0; AVB_HEADER];
    dev.read_at(section.offset, &mut h)?;
    if &h[..4] != b"AVB0" {
        return Ok(None);
    }
    let auth = be64(&h, 12);
    let aux = be64(&h, 20);
    let sec = |off: usize| Section {
        offset: be64(&h, off),
        size: be64(&h, off + 8),
    };
    let desc = sec(96);
    let mut descriptors = Vec::new();
    // Descriptors live in the auxiliary block, after the authentication one.
    let aux_start = (AVB_HEADER as u64).checked_add(auth);
    let desc_start = aux_start.and_then(|s| s.checked_add(desc.offset));
    let desc_end = desc_start.and_then(|s| s.checked_add(desc.size));
    if let (Some(start), Some(end)) = (desc_start, desc_end)
        && desc.offset.checked_add(desc.size).is_some_and(|e| e <= aux)
        && end <= section.size
        && desc.size <= MAX_VBMETA
    {
        let mut raw = vec![0; desc.size as usize];
        dev.read_at(section.offset + start, &mut raw)?;
        let mut pos = 0usize;
        while descriptors.len() < MAX_DESCRIPTORS && raw.len().saturating_sub(pos) >= 16 {
            let tag = be64(&raw, pos);
            let Ok(len) = usize::try_from(be64(&raw, pos + 8)) else {
                break;
            };
            let Some(body) = (pos + 16)
                .checked_add(len)
                .and_then(|end| raw.get(pos + 16..end))
            else {
                break;
            };
            descriptors.push(parse_descriptor(tag, body));
            pos += 16 + len;
        }
    }
    Ok(Some(Vbmeta {
        section,
        required_libavb_version: (be32(&h, 4), be32(&h, 8)),
        authentication_data_block_size: auth,
        auxiliary_data_block_size: aux,
        algorithm_type: be32(&h, 28),
        rollback_index: be64(&h, 112),
        flags: be32(&h, 120),
        rollback_index_location: be32(&h, 124),
        release_string: cstr(&h, 128, 48),
        hash: sec(32),
        signature: sec(48),
        public_key: sec(64),
        public_key_metadata: sec(80),
        descriptors,
    }))
}

fn parse_descriptor(tag: u64, body: &[u8]) -> AvbDescriptor {
    let other = || AvbDescriptor::Other {
        tag,
        data: body.to_vec(),
    };
    let take = |start: usize, len: usize| start.checked_add(len).and_then(|e| body.get(start..e));
    match tag {
        0 => {
            let (klen, vlen) = (be64(body, 0), be64(body, 8));
            let (Ok(klen), Ok(vlen)) = (usize::try_from(klen), usize::try_from(vlen)) else {
                return other();
            };
            // Key and value are each followed by a NUL.
            let key = take(16, klen);
            let value = klen.checked_add(17).and_then(|start| take(start, vlen));
            match (key, value) {
                (Some(k), Some(v)) => AvbDescriptor::Property {
                    key: String::from_utf8_lossy(k).into_owned(),
                    value: v.to_vec(),
                },
                _ => other(),
            }
        }
        2 => {
            let (name_len, salt_len, digest_len) = (
                be32(body, 40) as usize,
                be32(body, 44) as usize,
                be32(body, 48) as usize,
            );
            // image_size, hash_algorithm[32], three lengths, flags,
            // reserved[60].
            let base = 116usize;
            let name = take(base, name_len);
            let salt = take(base.saturating_add(name_len), salt_len);
            let digest = take(
                base.saturating_add(name_len).saturating_add(salt_len),
                digest_len,
            );
            match (name, salt, digest) {
                (Some(n), Some(s), Some(d)) => AvbDescriptor::Hash {
                    image_size: be64(body, 0),
                    hash_algorithm: cstr(body, 8, 32),
                    partition_name: String::from_utf8_lossy(n).into_owned(),
                    salt: s.to_vec(),
                    digest: d.to_vec(),
                    flags: be32(body, 52),
                },
                _ => other(),
            }
        }
        _ => other(),
    }
}

impl AndroidBoot {
    /// Open a boot or vendor boot image. The device may be the whole
    /// partition: padding, an AVB footer and unrelated data may follow the
    /// image, but every section must fit in the device.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let total = dev.total_size();
        if total < 8 {
            return Err(invalid("device too small"));
        }
        let mut magic = [0; 8];
        dev.read_at(0, &mut magic)?;
        let mut items = Vec::new();
        let mut add = |name: &str, section: Section| {
            if section.size > 0 {
                items.push(Item {
                    name: name.to_string(),
                    section,
                });
            }
        };
        let (header, image_size, page_size) = if &magic == BOOT_MAGIC {
            let (h, end) = parse_boot(dev, total)?;
            add("kernel", h.kernel);
            add("ramdisk", h.ramdisk);
            add("second", h.second);
            add("recovery_dtbo", h.recovery_dtbo);
            add("dtb", h.dtb);
            add("dt", h.dt);
            add("boot_signature", h.signature);
            let page = h.page_size;
            (Header::Boot(h), end, page)
        } else if &magic == VENDOR_MAGIC {
            let (h, end) = parse_vendor(dev, total)?;
            add("vendor_ramdisk", h.vendor_ramdisk);
            for (i, r) in h.ramdisks.iter().enumerate() {
                add(&format!("vendor_ramdisk{i:02}"), r.section);
            }
            add("dtb", h.dtb);
            add("bootconfig", h.bootconfig);
            let page = h.page_size;
            (Header::VendorBoot(h), end, page)
        } else {
            return Err(invalid("bad magic"));
        };

        let mut avb = Avb::default();
        if let Header::Boot(h) = &header {
            avb.boot_signature = parse_vbmeta(dev, total, h.signature)?;
        }
        if total >= AVB_FOOTER {
            let mut f = [0; AVB_FOOTER as usize];
            dev.read_at(total - AVB_FOOTER, &mut f)?;
            if &f[..4] == b"AVBf" {
                let footer = AvbFooter {
                    version_major: be32(&f, 4),
                    version_minor: be32(&f, 8),
                    original_image_size: be64(&f, 12),
                    vbmeta_offset: be64(&f, 20),
                    vbmeta_size: be64(&f, 28),
                };
                avb.vbmeta = parse_vbmeta(
                    dev,
                    total,
                    Section {
                        offset: footer.vbmeta_offset,
                        size: footer.vbmeta_size,
                    },
                )?;
                avb.footer = Some(footer);
            }
        }
        if avb.vbmeta.is_none() && image_size < total {
            // A vbmeta blob appended straight after the image, no footer.
            let section = Section {
                offset: image_size,
                size: AVB_HEADER as u64,
            };
            if let Some(mut v) = parse_vbmeta(dev, total, section)? {
                let size = (AVB_HEADER as u64)
                    .checked_add(v.authentication_data_block_size)
                    .and_then(|s| s.checked_add(v.auxiliary_data_block_size))
                    .filter(|&s| s <= total - image_size);
                if let Some(size) = size {
                    // Re-parse with the real extent to pick up descriptors.
                    let full = Section {
                        offset: image_size,
                        size,
                    };
                    if let Some(parsed) = parse_vbmeta(dev, total, full)? {
                        v = parsed;
                    }
                }
                avb.vbmeta = Some(v);
            }
        }
        if let Some(v) = &avb.vbmeta {
            items.push(Item {
                name: "vbmeta".to_string(),
                section: v.section,
            });
        }
        Ok(Self {
            header,
            avb,
            items,
            image_size,
            page_size,
        })
    }

    /// The typed header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The boot header, unless this is a vendor boot image.
    pub fn boot_header(&self) -> Option<&BootHeader> {
        match &self.header {
            Header::Boot(h) => Some(h),
            Header::VendorBoot(_) => None,
        }
    }

    /// The vendor boot header, when this is a vendor boot image.
    pub fn vendor_boot_header(&self) -> Option<&VendorBootHeader> {
        match &self.header {
            Header::VendorBoot(h) => Some(h),
            Header::Boot(_) => None,
        }
    }

    /// AVB footer and vbmeta data found with the image.
    pub fn avb(&self) -> &Avb {
        &self.avb
    }

    /// Size of the image proper: the end of its last section, page-aligned.
    pub fn image_size(&self) -> u64 {
        self.image_size
    }

    fn stats(&self) -> crate::fs::StatFs {
        crate::fs::StatFs {
            block_size: self.page_size,
            blocks: self.image_size.div_ceil(u64::from(self.page_size)),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: self.items.len() as u64 + 1,
            inodes_free: 0,
            name_max: 255,
        }
    }

    fn attrs(kind: EntryKind, size: u64, inode: u32) -> FileAttrs {
        FileAttrs {
            kind,
            mode: if kind == EntryKind::Dir { 0o555 } else { 0o444 },
            uid: 0,
            gid: 0,
            size,
            blocks: size.div_ceil(512),
            nlink: if kind == EntryKind::Dir { 2 } else { 1 },
            atime: 0,
            mtime: 0,
            ctime: 0,
            rdev: 0,
            inode,
        }
    }

    /// Resolve a path: the root, or one section by name.
    fn lookup(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let mut parts = path.split('/').filter(|s| !s.is_empty() && *s != ".");
        let Some(name) = parts.next() else {
            return Ok(Node {
                attrs: Self::attrs(EntryKind::Dir, 0, 1),
                section: Section::default(),
            });
        };
        let found = self
            .items
            .iter()
            .enumerate()
            .find(|(_, it)| it.name == name)
            .filter(|_| parts.next().is_none());
        let (i, item) = found
            .ok_or_else(|| Error::InvalidArgument(format!("android-boot: missing {path:?}")))?;
        Ok(Node {
            attrs: Self::attrs(EntryKind::Regular, item.section.size, i as u32 + 2),
            section: item.section,
        })
    }

    /// List the sections present in the image.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        if self.lookup(dev, path)?.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument(
                "android-boot: not a directory".into(),
            ));
        }
        Ok(self
            .items
            .iter()
            .enumerate()
            .map(|(i, it)| DirEntry {
                name: it.name.clone(),
                inode: i as u32 + 2,
                kind: EntryKind::Regular,
                size: it.section.size,
            })
            .collect())
    }

    /// Open a seekable reader over one section.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "android-boot: expected a regular file".into(),
            ));
        }
        Ok(FileReader {
            dev,
            start: node.section.offset,
            len: node.section.size,
            pos: 0,
        })
    }

    /// Boot images hold no symbolic links.
    pub fn read_symlink(&self, _dev: &mut dyn BlockDevice, _path: &str) -> Result<String> {
        Err(Error::InvalidArgument(
            "android-boot: expected a symbolic link".into(),
        ))
    }
}

/// A seekable section of a boot image, read straight from the device.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    start: u64,
    len: u64,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.len.saturating_sub(self.pos).min(buf.len() as u64) as usize;
        if n > 0 {
            // `start + len` was checked against the device size on open.
            self.dev
                .read_at(self.start + self.pos, &mut buf[..n])
                .map_err(io::Error::other)?;
            self.pos += n as u64;
        }
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.len) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "android-boot: invalid file offset",
            )
        })?;
        Ok(self.pos)
    }
}
