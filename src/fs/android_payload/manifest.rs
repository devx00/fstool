//! Typed view of `DeltaArchiveManifest` (AOSP
//! `system/update_engine/update_metadata.proto`).

use super::proto::{Reader, Value};
use crate::{Error, Result};

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("android-payload: {reason}"))
}

/// A run of blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Extent {
    pub start_block: u64,
    pub num_blocks: u64,
}

/// Size and SHA-256 of a partition image.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartitionInfo {
    pub size: u64,
    pub hash: Vec<u8>,
}

/// One signature of a `Signatures` message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Signature {
    /// Deprecated signature version field.
    pub version: Option<u32>,
    /// The signature, padded to the maximum size for its key.
    pub data: Vec<u8>,
    /// Length of the signature inside `data`, when recorded.
    pub unpadded_signature_size: Option<u32>,
}

/// Type of an install operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationType {
    Replace,
    ReplaceBz,
    /// Deprecated in-place move (minor version 1).
    Move,
    /// Deprecated in-place bsdiff (minor version 1).
    Bsdiff,
    SourceCopy,
    SourceBsdiff,
    Zero,
    Discard,
    ReplaceXz,
    Puffdiff,
    BrotliBsdiff,
    Zucchini,
    Lz4diffBsdiff,
    Lz4diffPuffdiff,
    ReplaceZstd,
    Unknown(u32),
}

impl OperationType {
    fn from_wire(v: u32) -> Self {
        match v {
            0 => Self::Replace,
            1 => Self::ReplaceBz,
            2 => Self::Move,
            3 => Self::Bsdiff,
            4 => Self::SourceCopy,
            5 => Self::SourceBsdiff,
            6 => Self::Zero,
            7 => Self::Discard,
            8 => Self::ReplaceXz,
            9 => Self::Puffdiff,
            10 => Self::BrotliBsdiff,
            11 => Self::Zucchini,
            12 => Self::Lz4diffBsdiff,
            13 => Self::Lz4diffPuffdiff,
            14 => Self::ReplaceZstd,
            other => Self::Unknown(other),
        }
    }

    /// The name used by `update_metadata.proto`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Replace => "REPLACE",
            Self::ReplaceBz => "REPLACE_BZ",
            Self::Move => "MOVE",
            Self::Bsdiff => "BSDIFF",
            Self::SourceCopy => "SOURCE_COPY",
            Self::SourceBsdiff => "SOURCE_BSDIFF",
            Self::Zero => "ZERO",
            Self::Discard => "DISCARD",
            Self::ReplaceXz => "REPLACE_XZ",
            Self::Puffdiff => "PUFFDIFF",
            Self::BrotliBsdiff => "BROTLI_BSDIFF",
            Self::Zucchini => "ZUCCHINI",
            Self::Lz4diffBsdiff => "LZ4DIFF_BSDIFF",
            Self::Lz4diffPuffdiff => "LZ4DIFF_PUFFDIFF",
            Self::ReplaceZstd => "REPLACE_ZSTD",
            Self::Unknown(_) => "UNKNOWN",
        }
    }

    /// Whether the operation reads the source (old) partition.
    pub fn needs_source(self) -> bool {
        matches!(
            self,
            Self::Move
                | Self::Bsdiff
                | Self::SourceCopy
                | Self::SourceBsdiff
                | Self::Puffdiff
                | Self::BrotliBsdiff
                | Self::Zucchini
                | Self::Lz4diffBsdiff
                | Self::Lz4diffPuffdiff
        )
    }
}

/// One install operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub op_type: OperationType,
    /// Offset of the operation's blob, relative to the payload data section.
    pub data_offset: u64,
    pub data_length: u64,
    pub src_extents: Vec<Extent>,
    pub src_length: Option<u64>,
    pub dst_extents: Vec<Extent>,
    pub dst_length: Option<u64>,
    /// SHA-256 of the blob, when recorded.
    pub data_sha256_hash: Vec<u8>,
    /// SHA-256 of the source extents, when recorded.
    pub src_sha256_hash: Vec<u8>,
}

/// Type of a COW merge operation (Virtual A/B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowMergeType {
    Copy,
    Xor,
    Replace,
    Unknown(u32),
}

/// One merge-sequence entry (Virtual A/B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CowMergeOperation {
    pub merge_type: CowMergeType,
    pub src_extent: Extent,
    pub dst_extent: Extent,
    pub src_offset: u32,
}

/// One partition of the payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartitionUpdate {
    pub partition_name: String,
    pub run_postinstall: bool,
    pub postinstall_path: String,
    pub filesystem_type: String,
    pub postinstall_optional: bool,
    pub new_partition_signature: Vec<Signature>,
    /// Present for delta updates.
    pub old_partition_info: Option<PartitionInfo>,
    pub new_partition_info: Option<PartitionInfo>,
    pub operations: Vec<Operation>,
    /// Verity: blocks covered by the hash tree, and where the tree goes.
    pub hash_tree_data_extent: Option<Extent>,
    pub hash_tree_extent: Option<Extent>,
    pub hash_tree_algorithm: String,
    pub hash_tree_salt: Vec<u8>,
    /// FEC: blocks covered, and where the parity goes.
    pub fec_data_extent: Option<Extent>,
    pub fec_extent: Option<Extent>,
    pub fec_roots: u32,
    pub version: String,
    pub merge_operations: Vec<CowMergeOperation>,
    pub estimate_cow_size: Option<u64>,
    pub estimate_op_count_max: Option<u64>,
}

/// A dynamic partition group.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DynamicPartitionGroup {
    pub name: String,
    pub size: Option<u64>,
    pub partition_names: Vec<String>,
}

/// Dynamic partition and Virtual A/B settings of the target build.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DynamicPartitionMetadata {
    pub groups: Vec<DynamicPartitionGroup>,
    pub snapshot_enabled: bool,
    pub vabc_enabled: bool,
    pub vabc_compression_param: String,
    pub cow_version: Option<u32>,
    pub vabc_threaded: bool,
    pub vabc_batch_writes: bool,
    pub compression_factor: Option<u64>,
}

/// An APEX package of the target build.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApexInfo {
    pub package_name: String,
    pub version: i64,
    pub is_compressed: bool,
    pub decompressed_size: i64,
}

/// The payload manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub block_size: u32,
    /// Location of the payload signatures blob in the data section.
    pub signatures_offset: Option<u64>,
    pub signatures_size: Option<u64>,
    /// 0 for full payloads; the delta format generation otherwise.
    pub minor_version: u32,
    pub partitions: Vec<PartitionUpdate>,
    pub max_timestamp: Option<i64>,
    pub dynamic_partition_metadata: Option<DynamicPartitionMetadata>,
    pub partial_update: bool,
    pub apex_info: Vec<ApexInfo>,
    pub security_patch_level: String,
}

fn extent(buf: &[u8]) -> Result<Extent> {
    let mut e = Extent::default();
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => e.start_block = v.uint()?,
            2 => e.num_blocks = v.uint()?,
            _ => {}
        }
    }
    Ok(e)
}

fn partition_info(buf: &[u8]) -> Result<PartitionInfo> {
    let mut p = PartitionInfo::default();
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => p.size = v.uint()?,
            2 => p.hash = v.bytes()?.to_vec(),
            _ => {}
        }
    }
    Ok(p)
}

fn signature(buf: &[u8]) -> Result<Signature> {
    let mut s = Signature::default();
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => s.version = Some(v.uint32()?),
            2 => s.data = v.bytes()?.to_vec(),
            3 => s.unpadded_signature_size = Some(v.uint32()?),
            _ => {}
        }
    }
    Ok(s)
}

/// Parse a `Signatures` message.
pub(crate) fn signatures(buf: &[u8]) -> Result<Vec<Signature>> {
    let mut out = Vec::new();
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        if f == 1 {
            out.push(signature(v.bytes()?)?);
        }
    }
    Ok(out)
}

fn operation(buf: &[u8]) -> Result<Operation> {
    let mut op = Operation {
        op_type: OperationType::Replace,
        data_offset: 0,
        data_length: 0,
        src_extents: Vec::new(),
        src_length: None,
        dst_extents: Vec::new(),
        dst_length: None,
        data_sha256_hash: Vec::new(),
        src_sha256_hash: Vec::new(),
    };
    let mut typed = false;
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => {
                op.op_type = OperationType::from_wire(v.uint32()?);
                typed = true;
            }
            2 => op.data_offset = v.uint()?,
            3 => op.data_length = v.uint()?,
            4 => op.src_extents.push(extent(v.bytes()?)?),
            5 => op.src_length = Some(v.uint()?),
            6 => op.dst_extents.push(extent(v.bytes()?)?),
            7 => op.dst_length = Some(v.uint()?),
            8 => op.data_sha256_hash = v.bytes()?.to_vec(),
            9 => op.src_sha256_hash = v.bytes()?.to_vec(),
            _ => {}
        }
    }
    if !typed {
        return Err(invalid("install operation without a type"));
    }
    Ok(op)
}

fn merge_operation(buf: &[u8]) -> Result<CowMergeOperation> {
    let mut m = CowMergeOperation {
        merge_type: CowMergeType::Copy,
        src_extent: Extent::default(),
        dst_extent: Extent::default(),
        src_offset: 0,
    };
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => {
                m.merge_type = match v.uint32()? {
                    0 => CowMergeType::Copy,
                    1 => CowMergeType::Xor,
                    2 => CowMergeType::Replace,
                    other => CowMergeType::Unknown(other),
                }
            }
            2 => m.src_extent = extent(v.bytes()?)?,
            3 => m.dst_extent = extent(v.bytes()?)?,
            4 => m.src_offset = v.uint32()?,
            _ => {}
        }
    }
    Ok(m)
}

fn partition(buf: &[u8]) -> Result<PartitionUpdate> {
    let mut p = PartitionUpdate {
        fec_roots: 2,
        ..Default::default()
    };
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => p.partition_name = v.string()?,
            2 => p.run_postinstall = v.boolean()?,
            3 => p.postinstall_path = v.string()?,
            4 => p.filesystem_type = v.string()?,
            5 => p.new_partition_signature.push(signature(v.bytes()?)?),
            6 => p.old_partition_info = Some(partition_info(v.bytes()?)?),
            7 => p.new_partition_info = Some(partition_info(v.bytes()?)?),
            8 => p.operations.push(operation(v.bytes()?)?),
            9 => p.postinstall_optional = v.boolean()?,
            10 => p.hash_tree_data_extent = Some(extent(v.bytes()?)?),
            11 => p.hash_tree_extent = Some(extent(v.bytes()?)?),
            12 => p.hash_tree_algorithm = v.string()?,
            13 => p.hash_tree_salt = v.bytes()?.to_vec(),
            14 => p.fec_data_extent = Some(extent(v.bytes()?)?),
            15 => p.fec_extent = Some(extent(v.bytes()?)?),
            16 => p.fec_roots = v.uint32()?,
            17 => p.version = v.string()?,
            18 => p.merge_operations.push(merge_operation(v.bytes()?)?),
            19 => p.estimate_cow_size = Some(v.uint()?),
            20 => p.estimate_op_count_max = Some(v.uint()?),
            _ => {}
        }
    }
    if p.partition_name.is_empty() {
        return Err(invalid("partition update without a name"));
    }
    Ok(p)
}

fn group(buf: &[u8]) -> Result<DynamicPartitionGroup> {
    let mut g = DynamicPartitionGroup::default();
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => g.name = v.string()?,
            2 => g.size = Some(v.uint()?),
            3 => g.partition_names.push(v.string()?),
            _ => {}
        }
    }
    Ok(g)
}

fn dynamic_metadata(buf: &[u8]) -> Result<DynamicPartitionMetadata> {
    let mut d = DynamicPartitionMetadata::default();
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => d.groups.push(group(v.bytes()?)?),
            2 => d.snapshot_enabled = v.boolean()?,
            3 => d.vabc_enabled = v.boolean()?,
            4 => d.vabc_compression_param = v.string()?,
            5 => d.cow_version = Some(v.uint32()?),
            6 => {
                let mut fr = Reader::new(v.bytes()?);
                while let Some((ff, fv)) = fr.next()? {
                    match ff {
                        1 => d.vabc_threaded = fv.boolean()?,
                        2 => d.vabc_batch_writes = fv.boolean()?,
                        _ => {}
                    }
                }
            }
            7 => d.compression_factor = Some(v.uint()?),
            _ => {}
        }
    }
    Ok(d)
}

fn apex(buf: &[u8]) -> Result<ApexInfo> {
    let mut a = ApexInfo::default();
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => a.package_name = v.string()?,
            2 => a.version = v.uint()? as i64,
            3 => a.is_compressed = v.boolean()?,
            4 => a.decompressed_size = v.uint()? as i64,
            _ => {}
        }
    }
    Ok(a)
}

impl Manifest {
    /// Parse a serialized `DeltaArchiveManifest`.
    pub(crate) fn parse(buf: &[u8]) -> Result<Self> {
        let mut m = Manifest {
            block_size: 4096,
            signatures_offset: None,
            signatures_size: None,
            minor_version: 0,
            partitions: Vec::new(),
            max_timestamp: None,
            dynamic_partition_metadata: None,
            partial_update: false,
            apex_info: Vec::new(),
            security_patch_level: String::new(),
        };
        let mut r = Reader::new(buf);
        while let Some((f, v)) = r.next()? {
            let v: Value<'_> = v;
            match f {
                3 => m.block_size = v.uint32()?,
                4 => m.signatures_offset = Some(v.uint()?),
                5 => m.signatures_size = Some(v.uint()?),
                12 => m.minor_version = v.uint32()?,
                13 => m.partitions.push(partition(v.bytes()?)?),
                14 => m.max_timestamp = Some(v.uint()? as i64),
                15 => m.dynamic_partition_metadata = Some(dynamic_metadata(v.bytes()?)?),
                16 => m.partial_update = v.boolean()?,
                17 => m.apex_info.push(apex(v.bytes()?)?),
                18 => m.security_patch_level = v.string()?,
                _ => {}
            }
        }
        Ok(m)
    }
}
