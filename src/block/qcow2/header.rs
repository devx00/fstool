//! qcow2 header — v2 and v3, plus the 48-byte QCOW version 1 header
//! (same magic; see [`Header::decode`]), which is normalised into the
//! same struct.
//!
//! The header is the first cluster of a qcow2 file. All multi-byte fields
//! are **big-endian** (unlike everything else in fstool).
//!
//! Layout:
//!
//! ```text
//!     0   4  magic                       "QFI\xfb"
//!     4   4  version                     2 or 3
//!     8   8  backing_file_offset         byte offset of the backing filename
//!    16   4  backing_file_size           its length in bytes (no NUL)
//!    20   4  cluster_bits                e.g. 16 → 64 KiB clusters
//!    24   8  size                        virtual size in bytes
//!    32   4  crypt_method                0 none / 1 legacy AES / 2 LUKS
//!    36   4  l1_size                     entries in the L1 table
//!    40   8  l1_table_offset             byte offset of the L1 table
//!    48   8  refcount_table_offset       byte offset of the refcount table
//!    56   4  refcount_table_clusters     number of clusters in refcount table
//!    60   4  nb_snapshots                internal snapshots (read-only if nonzero)
//!    64   8  snapshots_offset            0
//!    --- v3-only below ---
//!    72   8  incompatible_features       dirty / corrupt / data file / compression / extended L2
//!    80   8  compatible_features         informational
//!    88   8  autoclear_features          bitmaps / raw data file
//!    96   4  refcount_order              0..=6: refcounts of 1 to 64 bits (writing needs 4)
//!   100   4  header_length               ≥ 104 for v3
//! ```
//!
//! ## Header extensions
//!
//! Everything between `header_length` and the end of the first cluster is
//! a chain of optional extensions, each `u32` type + `u32` length + data
//! padded to a multiple of 8. A type-0 record ends the chain. The ones
//! interpreted here are `0xE2792ACA` (the backing file's *format* name,
//! so a raw backing file is not mistaken for a qcow2), `0x0537BE77`
//! (where the embedded LUKS header lives, for `crypt_method = 2`),
//! `0x44415441` (the external data file's name), `0x6803F857` (the
//! feature name table) and `0x23852875` (the bitmap directory). Unknown
//! extensions are carried through untouched — the spec requires readers
//! to ignore what they do not recognise.

use std::io::Read;

use crate::Result;

pub const MAGIC: [u8; 4] = *b"QFI\xfb";
pub const VERSION_V2: u32 = 2;
pub const VERSION_V3: u32 = 3;
pub const V2_HEADER_LEN: usize = 72;
pub const V3_HEADER_LEN: usize = 104;
/// The original QCOW format (`-f qcow`): same magic, version 1, a 48-byte
/// header and no refcounts. Read-only here.
pub const VERSION_V1: u32 = 1;
pub const V1_HEADER_LEN: usize = 48;

const CLUSTER_BITS: std::ops::RangeInclusive<u32> = 9..=21;

/// Validate a cluster size in bytes and return its qcow2 `cluster_bits`
/// field. Readers and writers support powers of two from 512 B to 2 MiB.
pub fn cluster_bits_for_size(cluster_size: u32) -> Result<u32> {
    let bits = cluster_size.trailing_zeros();
    if !cluster_size.is_power_of_two() || !CLUSTER_BITS.contains(&bits) {
        return Err(crate::Error::InvalidArgument(format!(
            "qcow2: cluster_size {cluster_size} must be a power of two from 512 B to 2 MiB"
        )));
    }
    Ok(bits)
}

/// Largest L1 table qemu accepts, in bytes (`QCOW_MAX_L1_SIZE`): 32 MiB,
/// i.e. 4 M entries.
pub const MAX_L1_BYTES: u64 = 0x0200_0000;

/// Header-extension type tags (qcow2 spec §"Header extensions").
pub mod ext_type {
    /// Terminates the extension chain.
    pub const END: u32 = 0x0000_0000;
    /// Backing file format name, e.g. `"raw"` or `"qcow2"`.
    pub const BACKING_FORMAT: u32 = 0xE279_2ACA;
    /// Human-readable names for the feature bits.
    pub const FEATURE_NAME_TABLE: u32 = 0x6803_F857;
    /// Bitmaps directory.
    pub const BITMAPS: u32 = 0x2385_2875;
    /// Full-disk-encryption header pointer: two big-endian u64s, the
    /// offset and length of the embedded LUKS header.
    pub const CRYPTO_HEADER: u32 = 0x0537_BE77;
    /// External data file name.
    pub const EXTERNAL_DATA_FILE: u32 = 0x4441_5441;
}

/// One header extension, kept verbatim so extensions we do not interpret
/// survive a rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub kind: u32,
    pub data: Vec<u8>,
}

impl Extension {
    /// The payload as a UTF-8 string, for the name-carrying extensions.
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.data).ok()
    }
}

/// Parse the extension chain that starts at `start` and may run to `end`.
///
/// Stops at the first `END` record, at `end`, or at the first malformed
/// record — a truncated tail is treated as "no more extensions" rather
/// than an error, because qemu itself tolerates trailing junk in the
/// header cluster.
pub fn parse_extensions(buf: &[u8], start: usize, end: usize) -> Vec<Extension> {
    let mut out = Vec::new();
    let mut pos = start;
    let end = end.min(buf.len());
    while pos + 8 <= end {
        let kind = u32_be(buf, pos);
        let len = u32_be(buf, pos + 4) as usize;
        if kind == ext_type::END {
            break;
        }
        let body = pos + 8;
        // Each record's payload is padded out to a multiple of 8.
        let padded = len.next_multiple_of(8);
        if body + len > end || body.checked_add(padded).is_none() {
            break;
        }
        out.push(Extension {
            kind,
            data: buf[body..body + len].to_vec(),
        });
        pos = body + padded;
    }
    out
}

/// Serialise an extension chain, terminated by an `END` record.
pub fn encode_extensions(exts: &[Extension]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in exts {
        out.extend_from_slice(&e.kind.to_be_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_be_bytes());
        out.extend_from_slice(&e.data);
        // Pad the payload to an 8-byte boundary.
        out.resize(out.len().next_multiple_of(8), 0);
    }
    out.extend_from_slice(&ext_type::END.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// `crypt_method` values.
pub mod crypt {
    /// Plaintext image.
    pub const NONE: u32 = 0;
    /// The legacy AES-CBC scheme. qemu still reads these but has refused
    /// to create them since 2.9.
    pub const AES: u32 = 1;
    /// LUKS, with the header embedded in the image and located by the
    /// [`CRYPTO_HEADER`](super::ext_type::CRYPTO_HEADER) extension.
    pub const LUKS: u32 = 2;
}

/// v3 incompatible-feature bits. All five the specification defines are
/// understood by the reader; the writer refuses every one but
/// `COMPRESSION_TYPE` (see [`Header::writer_unsupported`]).
pub mod incompat {
    pub const DIRTY: u64 = 1 << 0;
    pub const CORRUPT: u64 = 1 << 1;
    pub const EXTERNAL_DATA_FILE: u64 = 1 << 2;
    pub const COMPRESSION_TYPE: u64 = 1 << 3;
    pub const EXTENDED_L2: u64 = 1 << 4;
}

/// v3 compatible-feature bits.
pub mod compat {
    /// Refcounts may be stale; paired with [`incompat::DIRTY`](super::incompat::DIRTY).
    pub const LAZY_REFCOUNTS: u64 = 1 << 0;
}

/// v3 autoclear-feature bits.
pub mod autoclear {
    /// The bitmaps extension is consistent with the image contents.
    pub const BITMAPS: u64 = 1 << 0;
    /// The external data file is a consistent standalone raw image.
    pub const DATA_FILE_RAW: u64 = 1 << 1;
}

/// One row of the feature-name-table extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureName {
    /// 0 = incompatible, 1 = compatible, 2 = autoclear.
    pub kind: u8,
    /// Bit number within that feature word.
    pub bit: u8,
    pub name: String,
}

/// The fixed part of the bitmaps extension: where the bitmap directory is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitmapsExtension {
    pub nb_bitmaps: u32,
    pub directory_size: u64,
    pub directory_offset: u64,
}

/// Decoded qcow2 header. Always normalised to v3-shaped fields — for
/// v2 inputs the v3-only values are filled in with their v2-equivalent
/// defaults (`incompatible_features = 0`, `refcount_order = 4`).
#[derive(Debug, Clone)]
pub struct Header {
    pub version: u32,
    pub backing_file_offset: u64,
    pub backing_file_size: u32,
    pub cluster_bits: u32,
    pub size: u64,
    pub crypt_method: u32,
    pub l1_size: u32,
    pub l1_table_offset: u64,
    pub refcount_table_offset: u64,
    pub refcount_table_clusters: u32,
    pub nb_snapshots: u32,
    pub snapshots_offset: u64,
    pub incompatible_features: u64,
    pub compatible_features: u64,
    pub autoclear_features: u64,
    pub refcount_order: u32,
    pub header_length: u32,
    /// Cluster compression codec: `0` = zlib/deflate (default), `1` = zstd.
    /// Only meaningful when some cluster is compressed; the
    /// `COMPRESSION_TYPE` incompatible bit is set iff this is non-zero.
    pub compression_type: u8,
    /// Header extensions, in the order they appeared. Kept verbatim so a
    /// rewrite preserves the ones we do not interpret.
    pub extensions: Vec<Extension>,
    /// QCOW version 1 only: log2 of the entries in one L2 table (which is
    /// not tied to the cluster size there). Zero for versions 2 and 3.
    pub v1_l2_bits: u32,
}

impl Header {
    /// Cluster size in bytes (`1 << cluster_bits`).
    pub fn cluster_size(&self) -> u64 {
        1u64 << self.cluster_bits
    }

    /// How many L1 entries it takes to map `size` bytes: one per L2 table,
    /// each of which covers `l2_entries × cluster_size` bytes.
    pub fn l1_entries_needed(&self) -> u64 {
        let l2_coverage = self.l2_entries_per_cluster() * self.cluster_size();
        self.size.div_ceil(l2_coverage)
    }

    /// Bytes per L2 entry: 16 with extended L2 entries, otherwise 8.
    pub fn l2_entry_size(&self) -> u64 {
        if self.extended_l2() { 16 } else { 8 }
    }

    /// Number of entries in one L2 table: `cluster_size / 8`, half that
    /// with extended L2 entries, and `1 << l2_bits` in a version 1 image.
    pub fn l2_entries_per_cluster(&self) -> u64 {
        if self.version == VERSION_V1 {
            1u64 << self.v1_l2_bits
        } else {
            self.cluster_size() / self.l2_entry_size()
        }
    }

    /// Bytes one L2 table occupies on disk.
    pub fn l2_table_bytes(&self) -> u64 {
        if self.version == VERSION_V1 {
            8u64 << self.v1_l2_bits
        } else {
            self.cluster_size()
        }
    }

    /// L2 entries are 128 bits wide and carry subcluster bitmaps.
    pub fn extended_l2(&self) -> bool {
        self.incompatible_features & incompat::EXTENDED_L2 != 0
    }

    /// Guest data lives in a separate file named by a header extension.
    pub fn has_external_data_file(&self) -> bool {
        self.incompatible_features & incompat::EXTERNAL_DATA_FILE != 0
    }

    /// The external data file is a consistent standalone raw image.
    pub fn data_file_raw(&self) -> bool {
        self.has_external_data_file() && self.autoclear_features & autoclear::DATA_FILE_RAW != 0
    }

    /// The image was not closed cleanly; its refcounts may be stale. The
    /// guest-visible mapping is still valid, so reading is unaffected.
    pub fn is_dirty(&self) -> bool {
        self.incompatible_features & incompat::DIRTY != 0
    }

    /// A writer found the metadata inconsistent and marked the image.
    pub fn is_corrupt(&self) -> bool {
        self.incompatible_features & incompat::CORRUPT != 0
    }

    /// Width of one refcount entry in bits (1, 2, 4, … 64).
    pub fn refcount_bits(&self) -> u32 {
        1u32 << self.refcount_order.min(6)
    }

    /// The external data file's name as the header spells it.
    pub fn external_data_file_name(&self) -> Option<&str> {
        self.extensions
            .iter()
            .find(|e| e.kind == ext_type::EXTERNAL_DATA_FILE)
            .and_then(|e| e.as_str())
            .map(|s| s.trim_end_matches('\0'))
            .filter(|s| !s.is_empty())
    }

    /// The feature name table, when the image carries one. Malformed rows
    /// (a short tail, a non-UTF-8 name) are skipped.
    pub fn feature_names(&self) -> Vec<FeatureName> {
        let Some(ext) = self
            .extensions
            .iter()
            .find(|e| e.kind == ext_type::FEATURE_NAME_TABLE)
        else {
            return Vec::new();
        };
        ext.data
            .chunks_exact(48)
            .filter_map(|row| {
                let name = row.get(2..)?;
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                Some(FeatureName {
                    kind: *row.first()?,
                    bit: *row.get(1)?,
                    name: std::str::from_utf8(name.get(..end)?).ok()?.to_owned(),
                })
            })
            .collect()
    }

    /// The bitmaps extension, when present and well-formed.
    pub fn bitmaps_extension(&self) -> Option<BitmapsExtension> {
        let ext = self
            .extensions
            .iter()
            .find(|e| e.kind == ext_type::BITMAPS)?;
        Some(BitmapsExtension {
            nb_bitmaps: u32::from_be_bytes(ext.data.get(0..4)?.try_into().ok()?),
            directory_size: u64::from_be_bytes(ext.data.get(8..16)?.try_into().ok()?),
            directory_offset: u64::from_be_bytes(ext.data.get(16..24)?.try_into().ok()?),
        })
    }

    /// Why the write paths cannot handle this image, if they cannot.
    /// Reading supports all of these; writing supports only the plain
    /// v2/v3 layout with 16-bit refcounts.
    pub fn writer_unsupported(&self) -> Option<String> {
        if self.version == VERSION_V1 {
            return Some("QCOW version 1 images are read-only".into());
        }
        if self.refcount_order != 4 {
            return Some(format!(
                "writing needs refcount_order=4 (16-bit refcounts), the image has {}",
                self.refcount_order
            ));
        }
        let bad = self.incompatible_features
            & (incompat::DIRTY
                | incompat::CORRUPT
                | incompat::EXTERNAL_DATA_FILE
                | incompat::EXTENDED_L2);
        if bad != 0 {
            return Some(format!(
                "incompatible features {bad:#x} not supported for writing \
                 (dirty/corrupt/external-data/extended-L2)"
            ));
        }
        // A writer that does not maintain what an autoclear bit promises
        // (persistent bitmaps, a raw data file) would have to clear the
        // bit and so invalidate it; refuse instead.
        if self.autoclear_features != 0 {
            return Some(format!(
                "autoclear features {:#x} (persistent bitmaps) would go stale on a write",
                self.autoclear_features
            ));
        }
        None
    }

    /// Decode the 48-byte QCOW version 1 header.
    fn decode_v1(buf: &[u8]) -> Result<Self> {
        let cluster_bits = u32::from(buf[32]);
        let l2_bits = u32::from(buf[33]);
        // The limits qemu's `block/qcow.c` enforces.
        if !(9..=16).contains(&cluster_bits) {
            return Err(crate::Error::InvalidImage(format!(
                "qcow (v1): cluster_bits {cluster_bits} out of range [9, 16]"
            )));
        }
        if !(6..=13).contains(&l2_bits) {
            return Err(crate::Error::InvalidImage(format!(
                "qcow (v1): l2_bits {l2_bits} out of range [6, 13]"
            )));
        }
        let size = u64_be(buf, 24);
        let crypt_method = u32_be(buf, 36);
        if crypt_method > crypt::AES {
            return Err(crate::Error::Unsupported(format!(
                "qcow (v1): unknown crypt_method {crypt_method}"
            )));
        }
        let l1_entries = size.div_ceil(1u64 << (cluster_bits + l2_bits));
        let l1_size = u32::try_from(l1_entries)
            .ok()
            .filter(|&n| n <= (i32::MAX as u32) / 8)
            .ok_or_else(|| {
                crate::Error::InvalidImage(format!(
                    "qcow (v1): a {size}-byte disk needs {l1_entries} L1 entries, too many"
                ))
            })?;
        Ok(Self {
            version: VERSION_V1,
            backing_file_offset: u64_be(buf, 8),
            backing_file_size: u32_be(buf, 16),
            cluster_bits,
            size,
            crypt_method,
            l1_size,
            l1_table_offset: u64_be(buf, 40),
            refcount_table_offset: 0,
            refcount_table_clusters: 0,
            nb_snapshots: 0,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length: V1_HEADER_LEN as u32,
            compression_type: 0,
            extensions: Vec::new(),
            v1_l2_bits: l2_bits,
        })
    }

    /// Decode from a byte buffer. The buffer must contain at least the
    /// fixed-length v2 or v3 header — extra trailing bytes (extensions,
    /// padding) are ignored.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < V1_HEADER_LEN {
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: header buffer is {} bytes, need ≥ {V1_HEADER_LEN}",
                buf.len()
            )));
        }
        if buf[0..4] != MAGIC {
            return Err(crate::Error::InvalidImage(
                "qcow2: bad magic (not a qcow2 image)".into(),
            ));
        }
        let version = u32_be(buf, 4);
        if version == VERSION_V1 {
            return Self::decode_v1(buf);
        }
        if version != VERSION_V2 && version != VERSION_V3 {
            return Err(crate::Error::Unsupported(format!(
                "qcow2: only versions 1, 2 and 3 are supported (got {version})"
            )));
        }
        if buf.len() < V2_HEADER_LEN {
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: header buffer is {} bytes, need ≥ {V2_HEADER_LEN}",
                buf.len()
            )));
        }
        let cluster_bits = u32_be(buf, 20);
        if !CLUSTER_BITS.contains(&cluster_bits) {
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: cluster_bits {cluster_bits} out of range [9, 21]"
            )));
        }
        let mut h = Self {
            version,
            backing_file_offset: u64_be(buf, 8),
            backing_file_size: u32_be(buf, 16),
            cluster_bits,
            size: u64_be(buf, 24),
            crypt_method: u32_be(buf, 32),
            l1_size: u32_be(buf, 36),
            l1_table_offset: u64_be(buf, 40),
            refcount_table_offset: u64_be(buf, 48),
            refcount_table_clusters: u32_be(buf, 56),
            nb_snapshots: u32_be(buf, 60),
            snapshots_offset: u64_be(buf, 64),
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4, // v2 implicit
            header_length: V2_HEADER_LEN as u32,
            compression_type: 0,
            extensions: Vec::new(),
            v1_l2_bits: 0,
        };
        if version == VERSION_V3 {
            if buf.len() < V3_HEADER_LEN {
                return Err(crate::Error::InvalidImage(format!(
                    "qcow2: v3 header truncated ({} bytes, need ≥ {V3_HEADER_LEN})",
                    buf.len()
                )));
            }
            h.incompatible_features = u64_be(buf, 72);
            h.compatible_features = u64_be(buf, 80);
            h.autoclear_features = u64_be(buf, 88);
            h.refcount_order = u32_be(buf, 96);
            h.header_length = u32_be(buf, 100);
            if h.header_length < V3_HEADER_LEN as u32 {
                return Err(crate::Error::InvalidImage(format!(
                    "qcow2: v3 header_length {} < {V3_HEADER_LEN}",
                    h.header_length
                )));
            }
            // `compression_type` is the first additional-field byte at offset
            // 104, present when the header extends past the fixed v3 layout.
            if h.header_length > V3_HEADER_LEN as u32 && buf.len() > V3_HEADER_LEN {
                h.compression_type = buf[V3_HEADER_LEN];
            }
        }
        // Extensions follow the fixed header. They end at the backing
        // filename when there is one (it is placed right after the chain),
        // otherwise at the end of whatever the caller read.
        let ext_start = h.header_length as usize;
        let ext_end = if h.backing_file_offset > 0 {
            (h.backing_file_offset as usize).min(buf.len())
        } else {
            buf.len()
        };
        if ext_start < ext_end {
            h.extensions = parse_extensions(buf, ext_start, ext_end);
        }
        h.validate()?;
        Ok(h)
    }

    /// Validate fields against fstool's supported subset.
    fn validate(&self) -> Result<()> {
        if self.crypt_method > crypt::LUKS {
            return Err(crate::Error::Unsupported(format!(
                "qcow2: unknown crypt_method {}",
                self.crypt_method
            )));
        }
        if self.refcount_order > 6 {
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: refcount_order {} exceeds 6 (64-bit refcounts)",
                self.refcount_order
            )));
        }
        // The L1 table has to cover the whole virtual disk: every write path
        // indexes it by `virtual offset / (entries per L2 * cluster size)`.
        // qemu refuses such an image too ("L1 table is too small"), so this
        // is not a legitimate layout — and it is capped at `QCOW_MAX_L1_SIZE`
        // just like there.
        if (self.l1_size as u64) * 8 > MAX_L1_BYTES {
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: l1_size {} exceeds the {} entry maximum",
                self.l1_size,
                MAX_L1_BYTES / 8
            )));
        }
        let needed = self.l1_entries_needed();
        if (self.l1_size as u64) < needed {
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: L1 table is too small ({} entries; the {}-byte virtual disk \
                 needs {needed} at cluster_bits {})",
                self.l1_size, self.size, self.cluster_bits
            )));
        }
        // Compression is supported (zlib + zstd). The `COMPRESSION_TYPE`
        // incompatible bit must be set iff `compression_type` is non-zero,
        // and we only understand types 0 (zlib) and 1 (zstd).
        if self.compression_type > 1 {
            return Err(crate::Error::Unsupported(format!(
                "qcow2: unsupported compression_type {}",
                self.compression_type
            )));
        }
        let ctype_bit = self.incompatible_features & incompat::COMPRESSION_TYPE != 0;
        if ctype_bit != (self.compression_type != 0) {
            return Err(crate::Error::InvalidImage(
                "qcow2: COMPRESSION_TYPE incompatible bit disagrees with compression_type".into(),
            ));
        }
        if self.extended_l2() && self.cluster_bits < 14 {
            // qemu's own limit: a subcluster is 1/32 of a cluster and may
            // not be smaller than a sector.
            return Err(crate::Error::InvalidImage(format!(
                "qcow2: extended L2 entries need clusters of at least 16 KiB \
                 (cluster_bits {})",
                self.cluster_bits
            )));
        }
        // Any other incompat bits we don't recognise → also refuse (spec
        // says we must refuse anything we don't understand). COMPRESSION_TYPE
        // is recognised and handled above.
        let known = incompat::DIRTY
            | incompat::CORRUPT
            | incompat::EXTERNAL_DATA_FILE
            | incompat::EXTENDED_L2
            | incompat::COMPRESSION_TYPE;
        let unknown = self.incompatible_features & !known;
        if unknown != 0 {
            return Err(crate::Error::Unsupported(format!(
                "qcow2: unknown incompatible_features {unknown:#x}"
            )));
        }
        Ok(())
    }

    /// Encode as a v3 header (always 104 bytes — we never write v2).
    /// Header extension area beyond is zero-padded by the caller out to
    /// a full cluster.
    pub fn encode_v3(&self) -> [u8; V3_HEADER_LEN] {
        let mut b = [0u8; V3_HEADER_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4..8].copy_from_slice(&VERSION_V3.to_be_bytes());
        b[8..16].copy_from_slice(&self.backing_file_offset.to_be_bytes());
        b[16..20].copy_from_slice(&self.backing_file_size.to_be_bytes());
        b[20..24].copy_from_slice(&self.cluster_bits.to_be_bytes());
        b[24..32].copy_from_slice(&self.size.to_be_bytes());
        b[32..36].copy_from_slice(&self.crypt_method.to_be_bytes());
        b[36..40].copy_from_slice(&self.l1_size.to_be_bytes());
        b[40..48].copy_from_slice(&self.l1_table_offset.to_be_bytes());
        b[48..56].copy_from_slice(&self.refcount_table_offset.to_be_bytes());
        b[56..60].copy_from_slice(&self.refcount_table_clusters.to_be_bytes());
        b[60..64].copy_from_slice(&self.nb_snapshots.to_be_bytes());
        b[64..72].copy_from_slice(&self.snapshots_offset.to_be_bytes());
        b[72..80].copy_from_slice(&self.incompatible_features.to_be_bytes());
        b[80..88].copy_from_slice(&self.compatible_features.to_be_bytes());
        b[88..96].copy_from_slice(&self.autoclear_features.to_be_bytes());
        b[96..100].copy_from_slice(&self.refcount_order.to_be_bytes());
        b[100..104].copy_from_slice(&(V3_HEADER_LEN as u32).to_be_bytes());
        b
    }
}

/// Read the first cluster's worth of header bytes from `r`. Returns the
/// full sector-aligned chunk so the caller can also inspect any v3
/// header extensions that follow the fixed-length section.
pub fn read_header_bytes(r: &mut (impl Read + ?Sized)) -> std::io::Result<[u8; V3_HEADER_LEN]> {
    let mut buf = [0u8; V3_HEADER_LEN];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(buf[off..off + 4].try_into().unwrap())
}

fn u64_be(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(buf[off..off + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_v3_header() -> Header {
        Header {
            version: VERSION_V3,
            backing_file_offset: 0,
            backing_file_size: 0,
            cluster_bits: 16,
            size: 64 * 1024 * 1024,
            crypt_method: 0,
            l1_size: 1,
            l1_table_offset: 3 * 65536,
            refcount_table_offset: 65536,
            refcount_table_clusters: 1,
            nb_snapshots: 0,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length: V3_HEADER_LEN as u32,
            compression_type: 0,
            extensions: Vec::new(),
            v1_l2_bits: 0,
        }
    }

    #[test]
    fn encode_decode_roundtrip_v3() {
        let h = sample_v3_header();
        let bytes = h.encode_v3();
        let decoded = Header::decode(&bytes).unwrap();
        assert_eq!(decoded.cluster_bits, 16);
        assert_eq!(decoded.cluster_size(), 65536);
        assert_eq!(decoded.size, 64 * 1024 * 1024);
        assert_eq!(decoded.l1_size, 1);
        assert_eq!(decoded.refcount_order, 4);
        assert_eq!(decoded.header_length, V3_HEADER_LEN as u32);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = sample_v3_header().encode_v3();
        bytes[0] = b'X';
        assert!(matches!(
            Header::decode(&bytes),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    /// An L1 table that does not reach the end of the virtual disk is
    /// refused at decode time (qemu: "L1 table is too small") — the write
    /// paths index it by virtual offset and used to panic past its end.
    #[test]
    fn rejects_l1_table_too_small_for_the_virtual_size() {
        // 64 KiB clusters: one L2 table covers 8192 × 64 KiB = 512 MiB.
        let mut h = sample_v3_header();
        h.size = 1024 * 1024 * 1024;
        h.l1_size = 1;
        assert_eq!(h.l1_entries_needed(), 2);
        let err = Header::decode(&h.encode_v3()).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidImage(_)), "{err}");
        h.l1_size = 2;
        Header::decode(&h.encode_v3()).expect("two entries cover 1 GiB");
        // Over-provisioning is fine (our own writer rounds up to clusters).
        h.l1_size = 8192;
        Header::decode(&h.encode_v3()).expect("a whole cluster of entries");
    }

    #[test]
    fn rejects_l1_table_past_qemu_maximum() {
        let mut h = sample_v3_header();
        h.l1_size = (MAX_L1_BYTES / 8) as u32 + 1;
        let err = Header::decode(&h.encode_v3()).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidImage(_)), "{err}");
    }

    #[test]
    fn accepts_zstd_compression_type() {
        // COMPRESSION_TYPE incompat bit + compression_type=1 (zstd) is now
        // a supported, well-formed header.
        let mut h = sample_v3_header();
        h.incompatible_features = incompat::COMPRESSION_TYPE;
        let mut bytes = [0u8; 512];
        bytes[..V3_HEADER_LEN].copy_from_slice(&h.encode_v3());
        bytes[100..104].copy_from_slice(&112u32.to_be_bytes()); // header_length
        bytes[104] = 1; // compression_type = zstd
        let decoded = Header::decode(&bytes).unwrap();
        assert_eq!(decoded.compression_type, 1);
        assert!(decoded.incompatible_features & incompat::COMPRESSION_TYPE != 0);
    }

    #[test]
    fn rejects_inconsistent_compression_bit() {
        // COMPRESSION_TYPE bit set but compression_type still 0 → inconsistent.
        let mut h = sample_v3_header();
        h.incompatible_features = incompat::COMPRESSION_TYPE;
        let mut bytes = [0u8; 512];
        bytes[..V3_HEADER_LEN].copy_from_slice(&h.encode_v3());
        bytes[100..104].copy_from_slice(&112u32.to_be_bytes());
        // byte 104 stays 0.
        assert!(matches!(
            Header::decode(&bytes),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    #[test]
    fn rejects_unknown_incompat_bit() {
        let mut h = sample_v3_header();
        h.incompatible_features = 1u64 << 30; // some future bit we don't know
        let bytes = h.encode_v3();
        assert!(matches!(
            Header::decode(&bytes),
            Err(crate::Error::Unsupported(_))
        ));
    }

    #[test]
    fn v2_decodes_with_defaults() {
        // Craft a v2 header by hand.
        let mut b = [0u8; V2_HEADER_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4..8].copy_from_slice(&2u32.to_be_bytes());
        b[20..24].copy_from_slice(&16u32.to_be_bytes()); // cluster_bits
        b[24..32].copy_from_slice(&(1024u64 * 1024 * 1024).to_be_bytes());
        b[36..40].copy_from_slice(&2u32.to_be_bytes()); // l1_size
        b[40..48].copy_from_slice(&(3 * 65536u64).to_be_bytes());
        b[48..56].copy_from_slice(&65536u64.to_be_bytes());
        b[56..60].copy_from_slice(&1u32.to_be_bytes());
        let h = Header::decode(&b).unwrap();
        assert_eq!(h.version, 2);
        assert_eq!(h.refcount_order, 4); // v2 implicit default
        assert_eq!(h.incompatible_features, 0);
    }
}
