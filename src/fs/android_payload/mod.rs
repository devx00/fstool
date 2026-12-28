//! Read Android A/B OTA payloads (`payload.bin`, magic `CrAU`, major
//! version 2) as produced by AOSP `delta_generator`.
//!
//! ```text
//! "CrAU" | version u64 BE (2) | manifest size u64 BE | metadata sig size u32 BE
//! manifest (protobuf DeltaArchiveManifest) | metadata signature (Signatures)
//! data blobs, addressed by each operation's data_offset / data_length
//! ```
//!
//! Every partition of the manifest is exposed as a file `<name>.img` in a
//! flat root directory. File data is produced on demand by applying the
//! install operations that cover the requested blocks:
//!
//! - full payloads: `REPLACE`, `REPLACE_BZ`, `REPLACE_XZ`, `REPLACE_ZSTD`,
//!   `ZERO`, `DISCARD`;
//! - deltas, against source partitions given to [`AndroidPayload::open_with`]:
//!   `SOURCE_COPY`, `SOURCE_BSDIFF`, `BROTLI_BSDIFF` (BSDIFF40 and BSDF2 with
//!   bzip2 or brotli streams), `PUFFDIFF` (puffin, bsdiff or raw zucchini
//!   inner patch) and `ZUCCHINI` (raw elements only; see [`zucchini`]).
//!
//! `LZ4DIFF_BSDIFF` / `LZ4DIFF_PUFFDIFF` need a bit-exact reimplementation
//! of liblz4's `LZ4_compress_destSize` / `LZ4_compress_HC_destSize` to
//! recompress EROFS clusters and report `Unsupported`; so do the in-place
//! `MOVE` / `BSDIFF` operations of minor version 1, whose result depends on
//! the order of application.
//!
//! Every blob is checked against the operation's `data_sha256_hash`, every
//! source read against `src_sha256_hash`; [`AndroidPayload::verify_partition`]
//! checks a whole partition against `new_partition_info.hash`. Blocks no
//! operation writes read as zeroes, except the dm-verity hash tree and FEC
//! regions the manifest asks the updater to compute, which are computed (see
//! [`verity`]). Signatures are parsed and exposed, not verified.

pub(crate) mod bspatch;
pub(crate) mod deflate;
pub mod manifest;
mod proto;
mod puffin;
mod verity;
mod zucchini;

use crate::block::BlockDevice;
use crate::compression::{self, Algo};
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
pub use manifest::{Manifest, Operation, OperationType, PartitionUpdate, Signature};
use purecrypto::hash::{Digest, Sha256};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};

readonly_filesystem!(AndroidPayload, "android-payload");

const MAGIC: &[u8; 4] = b"CrAU";
const HEADER: u64 = 24;
/// Largest output (or source input) of a single operation. delta_generator
/// caps operations at 200 MiB (`--chunk_size`).
const MAX_OP_BYTES: u64 = 1 << 30;
/// Buffer used for streaming hashes and copies.
const IO_CHUNK: usize = 1 << 16;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("android-payload: {reason}"))
}

fn unsupported(reason: &str) -> Error {
    Error::Unsupported(format!("android-payload: {reason}"))
}

/// The fixed payload header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadHeader {
    /// Major version; always 2.
    pub version: u64,
    pub manifest_size: u64,
    pub metadata_signature_size: u32,
    /// Absolute offset of the data section the operations index into.
    pub data_offset: u64,
}

/// Inputs the payload cannot supply.
#[derive(Default)]
pub struct Options {
    /// Source (old) partition images for delta payloads, by partition name
    /// (`system`; a slot suffix `_a` / `_b` is ignored).
    pub sources: Vec<(String, Box<dyn BlockDevice>)>,
}

impl Options {
    /// Add the source image of one partition.
    pub fn source(mut self, name: impl Into<String>, dev: Box<dyn BlockDevice>) -> Self {
        self.sources.push((name.into(), dev));
        self
    }
}

type Shared = Arc<Mutex<Box<dyn BlockDevice>>>;

fn lock(dev: &Shared) -> Result<std::sync::MutexGuard<'_, Box<dyn BlockDevice>>> {
    dev.lock()
        .map_err(|_| Error::InvalidArgument("android-payload: source lock poisoned".into()))
}

#[derive(Clone, Copy)]
enum RunKind {
    /// `ZERO` / `DISCARD`.
    Zero,
    /// `REPLACE`: bytes straight from the payload, at this absolute offset.
    Raw { op: usize, file: u64 },
    /// `SOURCE_COPY`: blocks of the source partition.
    Copy { op: usize, src_block: u64 },
    /// Any other operation: block `out_block` of its materialized output.
    Data { op: usize, out_block: u64 },
    /// Computed dm-verity hash tree, from this block of it.
    HashTree { block: u64 },
    /// Computed FEC parity, from this block of it.
    Fec { block: u64 },
}

#[derive(Clone, Copy)]
struct Run {
    start: u64,
    blocks: u64,
    kind: RunKind,
}

/// Everything needed to produce one partition's bytes.
struct Part {
    update: PartitionUpdate,
    size: u64,
    block_size: u64,
    data_offset: u64,
    payload_size: u64,
    /// Sorted by `start`, non-overlapping.
    runs: Vec<Run>,
    source: Option<Shared>,
    /// Per operation: 0 unchecked, 1 hashes verified.
    checked: Mutex<Vec<u8>>,
    /// Computed hash tree and FEC data, once needed.
    hash_tree: Mutex<Option<Arc<Vec<u8>>>>,
    fec: Mutex<Option<Arc<Vec<u8>>>>,
}

fn sha256_matches(expected: &[u8], data: &[u8]) -> bool {
    expected.is_empty() || Sha256::digest(data)[..] == *expected
}

fn total_blocks(extents: &[manifest::Extent]) -> Result<u64> {
    extents
        .iter()
        .try_fold(0u64, |acc, e| acc.checked_add(e.num_blocks))
        .ok_or_else(|| invalid("extent block count overflow"))
}

/// Decompress `data`, which must not expand past `max` bytes.
fn decode(algo: Algo, data: &[u8], max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    compression::make_reader(algo, data)?
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| invalid(&format!("{} stream: {e}", algo.name())))?;
    if out.len() > max {
        return Err(invalid("operation data expands past its extents"));
    }
    Ok(out)
}

impl Part {
    fn op(&self, index: usize) -> Result<&Operation> {
        self.update
            .operations
            .get(index)
            .ok_or_else(|| invalid("internal operation index"))
    }

    fn bytes(&self, blocks: u64) -> Result<usize> {
        blocks
            .checked_mul(self.block_size)
            .filter(|&b| b <= MAX_OP_BYTES)
            .and_then(|b| usize::try_from(b).ok())
            .ok_or_else(|| unsupported("operation larger than 1 GiB"))
    }

    fn is_checked(&self, op: usize) -> bool {
        self.checked
            .lock()
            .ok()
            .and_then(|c| c.get(op).copied())
            .is_some_and(|c| c != 0)
    }

    fn mark_checked(&self, op: usize) {
        if let Ok(mut c) = self.checked.lock()
            && let Some(slot) = c.get_mut(op)
        {
            *slot = 1;
        }
    }

    /// Absolute offset and length of an operation's blob.
    fn blob_range(&self, op: &Operation) -> Result<(u64, u64)> {
        let start = self
            .data_offset
            .checked_add(op.data_offset)
            .filter(|s| {
                s.checked_add(op.data_length)
                    .is_some_and(|e| e <= self.payload_size)
            })
            .ok_or_else(|| invalid("operation data lies outside the payload"))?;
        Ok((start, op.data_length))
    }

    /// Load and hash-check an operation's blob.
    fn blob(&self, dev: &mut dyn BlockDevice, op: &Operation) -> Result<Vec<u8>> {
        let (start, len) = self.blob_range(op)?;
        if len > MAX_OP_BYTES {
            return Err(unsupported("operation data larger than 1 GiB"));
        }
        // Bounded by the payload size (checked above) and the 1 GiB cap.
        let mut buf = vec![0; len as usize];
        dev.read_at(start, &mut buf)?;
        if !sha256_matches(&op.data_sha256_hash, &buf) {
            return Err(invalid("operation data hash mismatch"));
        }
        Ok(buf)
    }

    fn source(&self) -> Result<&Shared> {
        self.source.as_ref().ok_or_else(|| {
            Error::InvalidArgument(format!(
                "android-payload: delta operation needs the source image of {:?} (open_with)",
                self.update.partition_name
            ))
        })
    }

    /// Read and hash-check the source extents of a delta operation.
    fn source_data(&self, op: &Operation) -> Result<Vec<u8>> {
        let source = self.source()?;
        let len = self.bytes(total_blocks(&op.src_extents)?)?;
        let mut dev = lock(source)?;
        let size = dev.total_size();
        let mut buf = vec![0; len];
        let mut pos = 0usize;
        for e in &op.src_extents {
            let off = e
                .start_block
                .checked_mul(self.block_size)
                .ok_or_else(|| invalid("source extent overflow"))?;
            // `len` already bounds the sum of the extents.
            let n = (e.num_blocks * self.block_size) as usize;
            if off.checked_add(n as u64).is_none_or(|end| end > size) {
                return Err(invalid("source extent past the end of the source image"));
            }
            dev.read_at(off, &mut buf[pos..pos + n])?;
            pos += n;
        }
        if !sha256_matches(&op.src_sha256_hash, &buf) {
            return Err(invalid(
                "source data hash mismatch (wrong source image for this delta)",
            ));
        }
        Ok(buf)
    }

    /// Check the hashes of an operation that is read in place (`REPLACE`,
    /// `SOURCE_COPY`) the first time it is touched.
    fn check_in_place(&self, dev: &mut dyn BlockDevice, index: usize) -> Result<()> {
        if self.is_checked(index) {
            return Ok(());
        }
        let op = self.op(index)?;
        let mut buf = vec![0; IO_CHUNK];
        if op.op_type == OperationType::SourceCopy {
            if !op.src_sha256_hash.is_empty() {
                let mut src = lock(self.source()?)?;
                let mut h = Sha256::new();
                for e in &op.src_extents {
                    let mut off = e
                        .start_block
                        .checked_mul(self.block_size)
                        .ok_or_else(|| invalid("source extent overflow"))?;
                    let mut left = e
                        .num_blocks
                        .checked_mul(self.block_size)
                        .ok_or_else(|| invalid("source extent overflow"))?;
                    while left > 0 {
                        let n = left.min(IO_CHUNK as u64) as usize;
                        src.read_at(off, &mut buf[..n])?;
                        h.update(&buf[..n]);
                        off += n as u64;
                        left -= n as u64;
                    }
                }
                if h.finalize()[..] != *op.src_sha256_hash {
                    return Err(invalid(
                        "source data hash mismatch (wrong source image for this delta)",
                    ));
                }
            }
        } else if !op.data_sha256_hash.is_empty() {
            let (mut off, mut left) = self.blob_range(op)?;
            let mut h = Sha256::new();
            while left > 0 {
                let n = left.min(IO_CHUNK as u64) as usize;
                dev.read_at(off, &mut buf[..n])?;
                h.update(&buf[..n]);
                off += n as u64;
                left -= n as u64;
            }
            if h.finalize()[..] != *op.data_sha256_hash {
                return Err(invalid("operation data hash mismatch"));
            }
        }
        self.mark_checked(index);
        Ok(())
    }

    /// Produce the full output of one operation, padded to its extents.
    fn materialize(&self, dev: &mut dyn BlockDevice, index: usize) -> Result<Vec<u8>> {
        let op = self.op(index)?;
        let out_len = self.bytes(total_blocks(&op.dst_extents)?)?;
        let blob = self.blob(dev, op)?;
        let mut out = match op.op_type {
            OperationType::Replace => blob,
            OperationType::ReplaceBz => decode(Algo::Bzip2, &blob, out_len)?,
            OperationType::ReplaceXz => decode(Algo::Xz, &blob, out_len)?,
            OperationType::ReplaceZstd => decode(Algo::Zstd, &blob, out_len)?,
            OperationType::SourceBsdiff | OperationType::BrotliBsdiff => {
                bspatch::bspatch(&self.source_data(op)?, &blob, out_len as u64)?
            }
            OperationType::Puffdiff | OperationType::Zucchini => {
                puffin::puffpatch(&self.source_data(op)?, &blob, out_len)?
            }
            OperationType::Lz4diffBsdiff | OperationType::Lz4diffPuffdiff => {
                return Err(unsupported(
                    "LZ4DIFF operations need a bit-exact liblz4 (HC) compressor",
                ));
            }
            OperationType::Move | OperationType::Bsdiff => {
                return Err(unsupported(
                    "in-place MOVE/BSDIFF operations (minor version 1)",
                ));
            }
            OperationType::Unknown(t) => {
                return Err(unsupported(&format!("install operation type {t}")));
            }
            OperationType::Zero | OperationType::Discard | OperationType::SourceCopy => {
                return Err(invalid("internal: operation is not materialized"));
            }
        };
        if out.len() > out_len {
            return Err(invalid("operation output exceeds its extents"));
        }
        out.resize(out_len, 0);
        Ok(out)
    }
}

/// A resolved path: the root directory or one partition image.
pub struct Node {
    pub attrs: FileAttrs,
    part: Option<usize>,
}

/// An opened OTA payload.
pub struct AndroidPayload {
    header: PayloadHeader,
    manifest: Manifest,
    metadata_signatures: Vec<Signature>,
    payload_signatures: Vec<Signature>,
    parts: Vec<Arc<Part>>,
}

/// Whether the device starts with a major-version-2 payload header.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < HEADER {
        return Ok(false);
    }
    let mut h = [0; 12];
    dev.read_at(0, &mut h)?;
    Ok(&h[..4] == MAGIC && h[4..12] == 2u64.to_be_bytes())
}

/// Open a payload; see [`AndroidPayload::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<AndroidPayload> {
    AndroidPayload::open(dev)
}

fn be64(b: &[u8]) -> u64 {
    let mut w = [0; 8];
    w.copy_from_slice(&b[..8]);
    u64::from_be_bytes(w)
}

/// Strip an A/B slot suffix.
fn base_name(name: &str) -> &str {
    name.strip_suffix("_a")
        .or_else(|| name.strip_suffix("_b"))
        .unwrap_or(name)
}

impl AndroidPayload {
    /// Open a full payload, or a delta payload whose metadata is wanted
    /// without its data.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open a payload, supplying the source partitions a delta applies to.
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let total = dev.total_size();
        if total < HEADER {
            return Err(invalid("device too small"));
        }
        let mut h = [0; HEADER as usize];
        dev.read_at(0, &mut h)?;
        if &h[..4] != MAGIC {
            return Err(invalid("bad magic"));
        }
        let version = be64(&h[4..]);
        if version != 2 {
            return Err(unsupported(&format!("payload major version {version}")));
        }
        let manifest_size = be64(&h[12..]);
        let sig_size = u32::from_be_bytes([h[20], h[21], h[22], h[23]]);
        let sig_offset = HEADER
            .checked_add(manifest_size)
            .filter(|&o| o <= total)
            .ok_or_else(|| invalid("manifest extends past the payload"))?;
        let data_offset = sig_offset
            .checked_add(u64::from(sig_size))
            .filter(|&o| o <= total)
            .ok_or_else(|| invalid("metadata signature extends past the payload"))?;
        // Both are bounded by the device size.
        let mut raw = vec![0; manifest_size as usize];
        dev.read_at(HEADER, &mut raw)?;
        let manifest = Manifest::parse(&raw)?;
        let mut raw = vec![0; sig_size as usize];
        dev.read_at(sig_offset, &mut raw)?;
        let metadata_signatures = manifest::signatures(&raw)?;

        let mut payload_signatures = Vec::new();
        if let (Some(off), Some(size)) = (manifest.signatures_offset, manifest.signatures_size)
            && let Some(start) = data_offset.checked_add(off)
            && start.checked_add(size).is_some_and(|e| e <= total)
        {
            let mut raw = vec![0; size as usize];
            dev.read_at(start, &mut raw)?;
            // A payload being signed carries a zero-filled placeholder.
            payload_signatures = manifest::signatures(&raw).unwrap_or_default();
        }

        let block_size = u64::from(manifest.block_size);
        if block_size < 512 || !block_size.is_power_of_two() || block_size > 1 << 20 {
            return Err(invalid("invalid block size"));
        }
        let sources: Vec<(String, Shared)> = options
            .sources
            .into_iter()
            .map(|(n, d)| (n, Arc::new(Mutex::new(d))))
            .collect();
        let mut parts = Vec::new();
        for update in &manifest.partitions {
            let source = sources
                .iter()
                .find(|(n, _)| base_name(n) == base_name(&update.partition_name))
                .map(|(_, d)| d.clone());
            parts.push(Arc::new(build_part(
                update,
                block_size,
                data_offset,
                total,
                source,
            )?));
        }
        Ok(Self {
            header: PayloadHeader {
                version,
                manifest_size,
                metadata_signature_size: sig_size,
                data_offset,
            },
            manifest,
            metadata_signatures,
            payload_signatures,
            parts,
        })
    }

    /// The fixed header.
    pub fn header(&self) -> &PayloadHeader {
        &self.header
    }

    /// The parsed manifest.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Signatures over the header and manifest.
    pub fn metadata_signatures(&self) -> &[Signature] {
        &self.metadata_signatures
    }

    /// Signatures over the whole payload (the blob at `signatures_offset`).
    pub fn payload_signatures(&self) -> &[Signature] {
        &self.payload_signatures
    }

    /// Whether any operation needs a source partition.
    pub fn is_delta(&self) -> bool {
        self.manifest
            .partitions
            .iter()
            .flat_map(|p| &p.operations)
            .any(|op| op.op_type.needs_source())
    }

    /// Size in bytes of a partition image.
    pub fn partition_size(&self, name: &str) -> Option<u64> {
        self.part(name).map(|p| p.size)
    }

    fn part(&self, name: &str) -> Option<&Arc<Part>> {
        self.parts.iter().find(|p| p.update.partition_name == name)
    }

    /// Open a seekable reader over one partition image, by partition name.
    pub fn open_partition<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        name: &str,
    ) -> Result<FileReader<'a>> {
        let part = self.part(name).ok_or_else(|| {
            Error::InvalidArgument(format!("android-payload: no partition {name:?}"))
        })?;
        Ok(FileReader {
            dev,
            part: part.clone(),
            pos: 0,
            cache: None,
        })
    }

    /// Produce a whole partition and compare its SHA-256 with the manifest's
    /// `new_partition_info.hash`. Fails with `InvalidImage` on a mismatch
    /// and with `Unsupported` when the manifest records no hash.
    pub fn verify_partition(&self, dev: &mut dyn BlockDevice, name: &str) -> Result<()> {
        let mut r = self.open_partition(dev, name)?;
        let want = r
            .part
            .update
            .new_partition_info
            .as_ref()
            .map(|i| i.hash.clone())
            .filter(|h| !h.is_empty())
            .ok_or_else(|| unsupported("the manifest records no partition hash"))?;
        let mut h = Sha256::new();
        let mut buf = vec![0; IO_CHUNK];
        loop {
            let n = r.read(&mut buf).map_err(|e| match e.downcast::<Error>() {
                Ok(inner) => inner,
                Err(e) => Error::Io(e),
            })?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        if h.finalize()[..] != *want {
            return Err(invalid(&format!("partition {name:?} hash mismatch")));
        }
        Ok(())
    }

    /// [`AndroidPayload::verify_partition`] for every partition.
    pub fn verify(&self, dev: &mut dyn BlockDevice) -> Result<()> {
        for p in &self.parts {
            self.verify_partition(dev, &p.update.partition_name)?;
        }
        Ok(())
    }

    fn stats(&self) -> crate::fs::StatFs {
        let bs = u64::from(self.manifest.block_size);
        crate::fs::StatFs {
            block_size: self.manifest.block_size,
            blocks: self.parts.iter().map(|p| p.size.div_ceil(bs)).sum(),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: self.parts.len() as u64 + 1,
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

    fn file_name(part: &Part) -> String {
        // Partition names are single path components on any real device;
        // keep the listing well-formed for hostile ones.
        format!("{}.img", part.update.partition_name.replace('/', "_"))
    }

    /// Resolve a path: the root, or `<partition>.img`.
    fn lookup(&self, _dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let mut parts = path.split('/').filter(|s| !s.is_empty() && *s != ".");
        let Some(name) = parts.next() else {
            return Ok(Node {
                attrs: Self::attrs(EntryKind::Dir, 0, 1),
                part: None,
            });
        };
        let found = self
            .parts
            .iter()
            .position(|p| Self::file_name(p) == name)
            .filter(|_| parts.next().is_none());
        let i = found
            .ok_or_else(|| Error::InvalidArgument(format!("android-payload: missing {path:?}")))?;
        Ok(Node {
            attrs: Self::attrs(EntryKind::Regular, self.parts[i].size, i as u32 + 2),
            part: Some(i),
        })
    }

    /// List the partition images.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        if self.lookup(dev, path)?.part.is_some() {
            return Err(Error::InvalidArgument(
                "android-payload: not a directory".into(),
            ));
        }
        Ok(self
            .parts
            .iter()
            .enumerate()
            .map(|(i, p)| DirEntry {
                name: Self::file_name(p),
                inode: i as u32 + 2,
                kind: EntryKind::Regular,
                size: p.size,
            })
            .collect())
    }

    /// Open a seekable reader over `<partition>.img`.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let node = self.lookup(dev, path)?;
        let i = node.part.ok_or_else(|| {
            Error::InvalidArgument("android-payload: expected a regular file".into())
        })?;
        Ok(FileReader {
            dev,
            part: self.parts[i].clone(),
            pos: 0,
            cache: None,
        })
    }

    /// Payloads hold no symbolic links.
    pub fn read_symlink(&self, _dev: &mut dyn BlockDevice, _path: &str) -> Result<String> {
        Err(Error::InvalidArgument(
            "android-payload: expected a symbolic link".into(),
        ))
    }
}

fn build_part(
    update: &PartitionUpdate,
    block_size: u64,
    data_offset: u64,
    payload_size: u64,
    source: Option<Shared>,
) -> Result<Part> {
    let mut runs = Vec::new();
    let mut end_block = 0u64;
    let mut push = |runs: &mut Vec<Run>, start: u64, blocks: u64, kind: RunKind| -> Result<()> {
        let end = start
            .checked_add(blocks)
            .filter(|e| e.checked_mul(block_size).is_some())
            .ok_or_else(|| invalid("extent overflow"))?;
        if blocks > 0 {
            end_block = end_block.max(end);
            runs.push(Run {
                start,
                blocks,
                kind,
            });
        }
        Ok(())
    };
    for (i, op) in update.operations.iter().enumerate() {
        match op.op_type {
            OperationType::Zero | OperationType::Discard => {
                for e in &op.dst_extents {
                    push(&mut runs, e.start_block, e.num_blocks, RunKind::Zero)?;
                }
            }
            OperationType::Replace => {
                // The blob maps one to one onto the destination extents; a
                // short blob leaves the tail of the last extent zeroed.
                let mut file = data_offset
                    .checked_add(op.data_offset)
                    .ok_or_else(|| invalid("operation data offset overflow"))?;
                let mut left = op.data_length;
                for e in &op.dst_extents {
                    let bytes = e
                        .num_blocks
                        .checked_mul(block_size)
                        .ok_or_else(|| invalid("extent overflow"))?;
                    let have = left.min(bytes) / block_size;
                    push(&mut runs, e.start_block, have, RunKind::Raw { op: i, file })?;
                    if have < e.num_blocks {
                        // A partial trailing block (never produced by
                        // delta_generator) is served through the slow path.
                        let skipped = have * block_size;
                        push(
                            &mut runs,
                            e.start_block + have,
                            e.num_blocks - have,
                            if left > skipped {
                                RunKind::Data {
                                    op: i,
                                    out_block: (op.data_length - left + skipped) / block_size,
                                }
                            } else {
                                RunKind::Zero
                            },
                        )?;
                    }
                    file = file.saturating_add(bytes);
                    left = left.saturating_sub(bytes);
                }
            }
            OperationType::SourceCopy => {
                if total_blocks(&op.src_extents)? != total_blocks(&op.dst_extents)? {
                    return Err(invalid("SOURCE_COPY extents differ in size"));
                }
                // Walk source and destination extents in lockstep.
                let mut src = op.src_extents.iter();
                let (mut src_block, mut src_left) = (0u64, 0u64);
                for e in &op.dst_extents {
                    let (mut start, mut left) = (e.start_block, e.num_blocks);
                    while left > 0 {
                        if src_left == 0 {
                            let s = src
                                .next()
                                .ok_or_else(|| invalid("SOURCE_COPY extents differ in size"))?;
                            (src_block, src_left) = (s.start_block, s.num_blocks);
                            continue;
                        }
                        let n = left.min(src_left);
                        push(&mut runs, start, n, RunKind::Copy { op: i, src_block })?;
                        start += n;
                        left -= n;
                        src_block = src_block.saturating_add(n);
                        src_left -= n;
                    }
                }
            }
            _ => {
                let mut out_block = 0u64;
                for e in &op.dst_extents {
                    push(
                        &mut runs,
                        e.start_block,
                        e.num_blocks,
                        RunKind::Data { op: i, out_block },
                    )?;
                    out_block = out_block
                        .checked_add(e.num_blocks)
                        .ok_or_else(|| invalid("extent overflow"))?;
                }
            }
        }
    }
    if let Some(e) = &update.hash_tree_extent {
        push(
            &mut runs,
            e.start_block,
            e.num_blocks,
            RunKind::HashTree { block: 0 },
        )?;
    }
    if let Some(e) = &update.fec_extent {
        push(
            &mut runs,
            e.start_block,
            e.num_blocks,
            RunKind::Fec { block: 0 },
        )?;
    }
    runs.sort_by_key(|r| r.start);
    for pair in runs.windows(2) {
        if pair[0].start + pair[0].blocks > pair[1].start {
            return Err(invalid("operations write overlapping extents"));
        }
    }
    let size = match &update.new_partition_info {
        Some(info) => info.size,
        // Checked in `push`.
        None => end_block * block_size,
    };
    Ok(Part {
        update: update.clone(),
        size,
        block_size,
        data_offset,
        payload_size,
        runs,
        source,
        checked: Mutex::new(vec![0; update.operations.len()]),
        hash_tree: Mutex::new(None),
        fec: Mutex::new(None),
    })
}

/// A seekable partition image, produced by applying install operations.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    part: Arc<Part>,
    pos: u64,
    /// Output of the most recently materialized operation.
    cache: Option<(usize, Vec<u8>)>,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.part.size
    }
}

/// Copy `buf.len()` bytes from `data` at `offset`, zero-filling past its end.
fn copy_padded(data: &[u8], offset: u64, buf: &mut [u8]) {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(data.len());
    let n = (data.len() - start).min(buf.len());
    buf[..n].copy_from_slice(&data[start..start + n]);
    buf[n..].fill(0);
}

impl FileReader<'_> {
    /// Fill `buf` from partition offset `pos`; the range lies inside one run
    /// or one gap.
    fn read_span(&mut self, pos: u64, buf: &mut [u8], run: Option<Run>) -> Result<()> {
        let part = self.part.clone();
        let bs = part.block_size;
        let Some(run) = run else {
            buf.fill(0);
            return Ok(());
        };
        let within = pos - run.start * bs;
        match run.kind {
            RunKind::Zero => buf.fill(0),
            RunKind::Raw { op, file } => {
                part.check_in_place(self.dev, op)?;
                let off = file
                    .checked_add(within)
                    .filter(|o| {
                        o.checked_add(buf.len() as u64)
                            .is_some_and(|e| e <= part.payload_size)
                    })
                    .ok_or_else(|| invalid("operation data lies outside the payload"))?;
                self.dev.read_at(off, buf)?;
            }
            RunKind::Copy { op, src_block } => {
                part.check_in_place(self.dev, op)?;
                let off = src_block
                    .checked_mul(bs)
                    .and_then(|o| o.checked_add(within))
                    .ok_or_else(|| invalid("source extent overflow"))?;
                lock(part.source()?)?.read_at(off, buf)?;
            }
            RunKind::Data { op, out_block } => {
                if self.cache.as_ref().is_none_or(|(i, _)| *i != op) {
                    self.cache = None;
                    self.cache = Some((op, part.materialize(self.dev, op)?));
                }
                if let Some((_, data)) = &self.cache {
                    copy_padded(data, out_block * bs + within, buf);
                }
            }
            RunKind::HashTree { block } => {
                let tree = verity::hash_tree(self, &part)?;
                copy_padded(&tree, block * bs + within, buf);
            }
            RunKind::Fec { block } => {
                let fec = verity::fec(self, &part)?;
                copy_padded(&fec, block * bs + within, buf);
            }
        }
        Ok(())
    }

    /// Positional read of the partition image.
    pub(crate) fn read_at(&mut self, mut pos: u64, mut buf: &mut [u8]) -> Result<()> {
        let size = self.part.size;
        if pos
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > size)
        {
            return Err(Error::OutOfBounds {
                offset: pos,
                len: buf.len() as u64,
                size,
            });
        }
        let bs = self.part.block_size;
        while !buf.is_empty() {
            let block = pos / bs;
            let i = self.part.runs.partition_point(|r| r.start <= block);
            let run = i
                .checked_sub(1)
                .and_then(|i| self.part.runs.get(i))
                .copied()
                .filter(|r| block < r.start + r.blocks);
            // The span ends with the run, or at the next run when in a gap.
            let end_block = match run {
                Some(r) => r.start + r.blocks,
                None => self.part.runs.get(i).map_or(u64::MAX / bs, |r| r.start),
            };
            let n = (end_block.saturating_mul(bs) - pos).min(buf.len() as u64) as usize;
            let (span, rest) = buf.split_at_mut(n);
            self.read_span(pos, span, run)?;
            pos += n as u64;
            buf = rest;
        }
        Ok(())
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self
            .part
            .size
            .saturating_sub(self.pos)
            .min(buf.len() as u64) as usize;
        if n > 0 {
            self.read_at(self.pos, &mut buf[..n])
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
            SeekFrom::End(x) => i128::from(self.part.size) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "android-payload: invalid file offset",
            )
        })?;
        Ok(self.pos)
    }
}
