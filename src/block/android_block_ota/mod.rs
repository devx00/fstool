//! Read Android block-based OTA packages: a `transfer.list` (versions 1-4)
//! with its `*.new.dat` (plain, brotli `.br` or `.lzma`) and `*.patch.dat`
//! companions, as written by AOSP `blockimgdiff.py` and applied on devices
//! by `bootable/recovery/updater/blockimg.cpp`.
//!
//! ```text
//! <version>                      1-4
//! <total blocks written>
//! <stash entries needed>         version 2+
//! <max blocks stashed at once>   version 2+
//! erase|zero|new <rangeset>
//! move   [<hash>] <tgt rangeset> <source spec>          (v1: <src> <tgt>)
//! bsdiff|imgdiff <patch offset> <patch length> [<src hash> <tgt hash>]
//!                <tgt rangeset> <source spec>           (v1: <src> <tgt>)
//! stash <id> <rangeset> | free <id>                     version 2+
//! compute_hash_tree <tree ranges> <data ranges> <algorithm> <salt> <root>
//! ```
//!
//! A rangeset is `count,start,end,...` over 4096-byte blocks; a source spec
//! is `<blocks> <rangeset>`, `<blocks> - <stash:rangeset>...` or
//! `<blocks> <rangeset> <positions> <stash:rangeset>...`.
//!
//! [`open_with`] executes the list symbolically: every target block ends up
//! described as zero, a block of the new-data stream, a block of the source
//! image, or a block of a patch result. The returned [`BlockOta`] is a
//! [`BlockDevice`] over the resulting image and resolves blocks on demand;
//! patches (`BSDIFF40`/`BSDF2`, and `IMGDIFF2` with its zlib-exact
//! recompression, see [`zdeflate`]) run when one of their blocks is read.
//! Full OTAs need only the new data; incrementals also need the patch data
//! and the source image. Version 3+ hashes of patch inputs and outputs are
//! checked when a patch runs; [`BlockOta::verify`] checks every hash of the
//! list, `move` and `stash` commands included.

// bsdiff and inflate are shared with the payload reader. The two readers are
// separate Cargo features: use its modules when it is compiled in, and
// compile the same files here otherwise.
#[cfg(not(feature = "android-payload"))]
#[path = "../../fs/android_payload/bspatch.rs"]
mod bspatch;
#[cfg(not(feature = "android-payload"))]
#[allow(dead_code)]
#[path = "../../fs/android_payload/deflate.rs"]
mod deflate;
mod zdeflate;

#[cfg(feature = "android-payload")]
use crate::fs::android_payload::{bspatch, deflate};

use crate::block::BlockDevice;
use crate::{Error, Result};
use purecrypto::hash::{Digest, Sha1, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Arc;

/// Block size of every block-based OTA.
pub const BLOCK_SIZE: u64 = 4096;
/// Largest transfer list accepted.
const MAX_LIST: u64 = 256 << 20;
/// Largest block number accepted (4 PiB images).
const MAX_BLOCK: u64 = 1 << 40;
/// Largest input or output of a single patch command.
const MAX_PATCH_BYTES: u64 = 1 << 30;
/// Most extent pieces kept for stashes and patch sources.
const MAX_PIECES: usize = 16 << 20;
/// Patch results may read other patch results only this deep.
const MAX_DEPTH: u32 = 8;
/// Compressed new data up to this (decompressed) size is kept in memory
/// once decoded, so random access does not restart the decoder.
#[cfg_attr(not(any(feature = "brotli", feature = "lzma")), allow(dead_code))]
const NEW_DATA_CACHE: u64 = 64 << 20;
/// Patch results kept for further reads.
const RESULT_CACHE: usize = 4;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("android-block-ota: {reason}"))
}

fn unsupported(reason: &str) -> Error {
    Error::Unsupported(format!("android-block-ota: {reason}"))
}

/// A set of block ranges, in list order; each pair is `[start, end)`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RangeSet(pub Vec<(u64, u64)>);

impl RangeSet {
    fn parse(text: &str) -> Result<Self> {
        let mut nums = text.split(',').map(|t| {
            t.parse::<u64>()
                .ok()
                .filter(|&n| n <= MAX_BLOCK)
                .ok_or_else(|| invalid("bad number in a range set"))
        });
        let count = nums.next().ok_or_else(|| invalid("empty range set"))??;
        let values: Vec<u64> = nums.collect::<Result<_>>()?;
        if count == 0 || count % 2 != 0 || values.len() as u64 != count {
            return Err(invalid("malformed range set"));
        }
        let mut out = Vec::with_capacity(values.len() / 2);
        let mut total = 0u64;
        for pair in values.chunks_exact(2) {
            if pair[0] >= pair[1] {
                return Err(invalid("empty or reversed range"));
            }
            // Each bound is at most MAX_BLOCK, so the sum cannot wrap
            // before this check trips.
            total += pair[1] - pair[0];
            if total > MAX_BLOCK {
                return Err(invalid("range set covers too many blocks"));
            }
            out.push((pair[0], pair[1]));
        }
        Ok(Self(out))
    }

    /// Number of blocks covered.
    pub fn blocks(&self) -> u64 {
        self.0.iter().map(|&(s, e)| e - s).sum()
    }

    fn end(&self) -> u64 {
        self.0.iter().map(|&(_, e)| e).max().unwrap_or(0)
    }
}

/// Where the source blocks of a `move` or patch command come from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SourceSpec {
    /// Blocks in the assembled source buffer.
    pub blocks: u64,
    /// Blocks read from the partition, if any.
    pub ranges: Option<RangeSet>,
    /// Positions of those blocks inside the buffer (all of it when `None`).
    pub positions: Option<RangeSet>,
    /// Stashes and their positions inside the buffer.
    pub stashes: Vec<(String, RangeSet)>,
}

/// Kind of a patch command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchKind {
    Bsdiff,
    Imgdiff,
}

/// One transfer list command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Erase(RangeSet),
    Zero(RangeSet),
    /// Take the next blocks of the new-data stream.
    New(RangeSet),
    Move {
        /// SHA-1 (hex) of the moved data, version 3+.
        hash: Option<String>,
        target: RangeSet,
        source: SourceSpec,
    },
    Patch {
        kind: PatchKind,
        /// Location of the patch in the patch data.
        offset: u64,
        length: u64,
        /// SHA-1 (hex) of the source buffer and of the result, version 3+.
        source_hash: Option<String>,
        target_hash: Option<String>,
        target: RangeSet,
        source: SourceSpec,
    },
    Stash {
        /// Slot number (version 2) or SHA-1 of the stashed blocks (3+).
        id: String,
        ranges: RangeSet,
    },
    Free {
        id: String,
    },
    ComputeHashTree {
        tree: RangeSet,
        data: RangeSet,
        algorithm: String,
        salt: Vec<u8>,
        /// Expected root hash, hex.
        root_hash: String,
    },
}

/// Compression of the new-data stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewDataCompression {
    /// `system.new.dat`
    None,
    /// `system.new.dat.br`
    Brotli,
    /// `system.new.dat.lzma`
    Lzma,
}

/// The companion files of a transfer list.
#[derive(Default)]
pub struct Options {
    /// `*.new.dat[.br|.lzma]`; needed when the list has `new` commands.
    pub new_data: Option<Box<dyn BlockDevice>>,
    /// Compression of `new_data`; detected when `None` (plain when the
    /// size matches the list, LZMA by its header, brotli otherwise).
    pub new_data_compression: Option<NewDataCompression>,
    /// `*.patch.dat`; needed when the list has patch commands.
    pub patch_data: Option<Box<dyn BlockDevice>>,
    /// The image an incremental OTA applies to.
    pub source: Option<Box<dyn BlockDevice>>,
}

impl Options {
    pub fn new_data(mut self, dev: Box<dyn BlockDevice>) -> Self {
        self.new_data = Some(dev);
        self
    }

    pub fn new_data_compression(mut self, c: NewDataCompression) -> Self {
        self.new_data_compression = Some(c);
        self
    }

    pub fn patch_data(mut self, dev: Box<dyn BlockDevice>) -> Self {
        self.patch_data = Some(dev);
        self
    }

    pub fn source(mut self, dev: Box<dyn BlockDevice>) -> Self {
        self.source = Some(dev);
        self
    }
}

// ---------------------------------------------------------------------------
// Transfer list
// ---------------------------------------------------------------------------

struct Tokens<'a> {
    it: std::str::SplitAsciiWhitespace<'a>,
}

impl<'a> Tokens<'a> {
    fn next(&mut self) -> Result<&'a str> {
        self.it
            .next()
            .ok_or_else(|| invalid("truncated transfer list command"))
    }

    fn number(&mut self) -> Result<u64> {
        self.next()?
            .parse()
            .map_err(|_| invalid("bad number in a transfer list command"))
    }

    fn ranges(&mut self) -> Result<RangeSet> {
        RangeSet::parse(self.next()?)
    }

    fn source(&mut self) -> Result<SourceSpec> {
        let blocks = self.number()?;
        if blocks > MAX_BLOCK {
            return Err(invalid("source block count out of range"));
        }
        let first = self.next()?;
        let mut spec = SourceSpec {
            blocks,
            ..Default::default()
        };
        let mut rest = self.it.by_ref().peekable();
        if first != "-" {
            spec.ranges = Some(RangeSet::parse(first)?);
            // A positions set follows only when stashes do.
            if let Some(tok) = rest.peek()
                && !tok.contains(':')
            {
                spec.positions = Some(RangeSet::parse(tok)?);
                rest.next();
            }
        }
        for tok in rest {
            let (id, ranges) = tok
                .split_once(':')
                .ok_or_else(|| invalid("malformed stash reference"))?;
            spec.stashes
                .push((id.to_string(), RangeSet::parse(ranges)?));
        }
        Ok(spec)
    }
}

fn hex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(invalid("bad hex string"));
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| invalid("bad hex")))
        .collect()
}

struct Header {
    version: u32,
    total_blocks: u64,
    stash_entries: u64,
    max_stash_blocks: u64,
}

fn parse_list(text: &str) -> Result<(Header, Vec<Command>)> {
    let mut lines = text.lines();
    let mut number = |what: &str| -> Result<u64> {
        lines
            .next()
            .and_then(|l| l.trim().parse().ok())
            .ok_or_else(|| invalid(&format!("bad transfer list header ({what})")))
    };
    let version = number("version")?;
    if !(1..=4).contains(&version) {
        return Err(unsupported(&format!("transfer list version {version}")));
    }
    let mut header = Header {
        version: version as u32,
        total_blocks: number("total blocks")?,
        stash_entries: 0,
        max_stash_blocks: 0,
    };
    if version >= 2 {
        header.stash_entries = number("stash entries")?;
        header.max_stash_blocks = number("stash blocks")?;
    }
    let mut commands = Vec::new();
    for line in lines {
        let mut t = Tokens {
            it: line.split_ascii_whitespace(),
        };
        let Some(word) = t.it.next() else {
            continue;
        };
        let cmd = match word {
            "erase" => Command::Erase(t.ranges()?),
            "zero" => Command::Zero(t.ranges()?),
            "new" => Command::New(t.ranges()?),
            "move" => {
                if version == 1 {
                    let source = t.ranges()?;
                    Command::Move {
                        hash: None,
                        target: t.ranges()?,
                        source: SourceSpec {
                            blocks: source.blocks(),
                            ranges: Some(source),
                            ..Default::default()
                        },
                    }
                } else {
                    let hash = if version >= 3 {
                        Some(t.next()?.to_ascii_lowercase())
                    } else {
                        None
                    };
                    Command::Move {
                        hash,
                        target: t.ranges()?,
                        source: t.source()?,
                    }
                }
            }
            "bsdiff" | "imgdiff" => {
                let kind = if word == "bsdiff" {
                    PatchKind::Bsdiff
                } else {
                    PatchKind::Imgdiff
                };
                let (offset, length) = (t.number()?, t.number()?);
                if version == 1 {
                    let source = t.ranges()?;
                    Command::Patch {
                        kind,
                        offset,
                        length,
                        source_hash: None,
                        target_hash: None,
                        target: t.ranges()?,
                        source: SourceSpec {
                            blocks: source.blocks(),
                            ranges: Some(source),
                            ..Default::default()
                        },
                    }
                } else {
                    let (source_hash, target_hash) = if version >= 3 {
                        (
                            Some(t.next()?.to_ascii_lowercase()),
                            Some(t.next()?.to_ascii_lowercase()),
                        )
                    } else {
                        (None, None)
                    };
                    Command::Patch {
                        kind,
                        offset,
                        length,
                        source_hash,
                        target_hash,
                        target: t.ranges()?,
                        source: t.source()?,
                    }
                }
            }
            "stash" if version >= 2 => Command::Stash {
                id: t.next()?.to_ascii_lowercase(),
                ranges: t.ranges()?,
            },
            "free" if version >= 2 => Command::Free {
                id: t.next()?.to_ascii_lowercase(),
            },
            "compute_hash_tree" if version >= 4 => Command::ComputeHashTree {
                tree: t.ranges()?,
                data: t.ranges()?,
                algorithm: t.next()?.to_string(),
                salt: hex(t.next()?)?,
                root_hash: t.next()?.to_ascii_lowercase(),
            },
            "abort" if version >= 4 => {
                return Err(invalid("the transfer list aborts the update (test list)"));
            }
            other => {
                return Err(invalid(&format!("unknown transfer list command {other:?}")));
            }
        };
        commands.push(cmd);
    }
    Ok((header, commands))
}

// ---------------------------------------------------------------------------
// Symbolic image
// ---------------------------------------------------------------------------

/// What a block holds. The payload is the index of the run's first block
/// in the space it refers to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ref {
    Zero,
    Source(u64),
    New(u64),
    /// Block of the result of recipe `.0`.
    Recipe(u32, u64),
}

impl Ref {
    fn advance(self, n: u64) -> Self {
        match self {
            Ref::Zero => Ref::Zero,
            Ref::Source(b) => Ref::Source(b + n),
            Ref::New(b) => Ref::New(b + n),
            Ref::Recipe(id, b) => Ref::Recipe(id, b + n),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Piece {
    blocks: u64,
    r: Ref,
}

/// Run-length map from block number to [`Ref`]; unmapped blocks are zero.
#[derive(Default)]
struct ExtentMap {
    runs: BTreeMap<u64, (u64, Ref)>,
}

impl ExtentMap {
    /// Make `at` a run boundary.
    fn split(&mut self, at: u64) {
        if let Some((&start, &(len, r))) = self.runs.range(..at).next_back()
            && start + len > at
        {
            self.runs.insert(start, (at - start, r));
            self.runs
                .insert(at, (start + len - at, r.advance(at - start)));
        }
    }

    fn set(&mut self, start: u64, len: u64, r: Ref) {
        if len == 0 {
            return;
        }
        let end = start + len;
        self.split(start);
        self.split(end);
        let stale: Vec<u64> = self.runs.range(start..end).map(|(&k, _)| k).collect();
        for k in stale {
            self.runs.remove(&k);
        }
        if r != Ref::Zero {
            self.runs.insert(start, (len, r));
        }
    }

    /// Append the pieces covering `[start, start + len)` to `out`.
    fn get(&self, start: u64, len: u64, out: &mut Vec<Piece>) {
        let end = start + len;
        let mut pos = start;
        let first = self
            .runs
            .range(..=start)
            .next_back()
            .filter(|&(&s, &(l, _))| s + l > start)
            .map_or(start, |(&s, _)| s);
        for (&s, &(l, r)) in self.runs.range(first..end) {
            if s > pos {
                out.push(Piece {
                    blocks: s - pos,
                    r: Ref::Zero,
                });
                pos = s;
            }
            let run_end = (s + l).min(end);
            if run_end > pos {
                out.push(Piece {
                    blocks: run_end - pos,
                    r: r.advance(pos - s),
                });
                pos = run_end;
            }
        }
        if pos < end {
            out.push(Piece {
                blocks: end - pos,
                r: Ref::Zero,
            });
        }
    }

    fn get_ranges(&self, ranges: &RangeSet) -> Vec<Piece> {
        let mut out = Vec::new();
        for &(s, e) in &ranges.0 {
            self.get(s, e - s, &mut out);
        }
        out
    }

    /// Write `pieces` over `ranges`, in order; both cover the same count.
    fn set_ranges(&mut self, ranges: &RangeSet, pieces: &[Piece]) {
        let mut it = pieces.iter().copied();
        let mut cur: Option<Piece> = None;
        for &(s, e) in &ranges.0 {
            let mut pos = s;
            while pos < e {
                let Some(p) = cur.take().or_else(|| it.next()) else {
                    // Fewer pieces than blocks: the rest is zero.
                    self.set(pos, e - pos, Ref::Zero);
                    break;
                };
                let n = p.blocks.min(e - pos);
                self.set(pos, n, p.r);
                pos += n;
                if n < p.blocks {
                    cur = Some(Piece {
                        blocks: p.blocks - n,
                        r: p.r.advance(n),
                    });
                }
            }
        }
    }
}

enum RecipeKind {
    Patch {
        kind: PatchKind,
        offset: u64,
        length: u64,
    },
    HashTree {
        sha1: bool,
        salt: Vec<u8>,
    },
}

/// A deferred computation whose result some target blocks hold.
struct Recipe {
    kind: RecipeKind,
    source: Vec<Piece>,
    source_blocks: u64,
    target_blocks: u64,
    source_hash: Option<String>,
    /// SHA-1 of the result, or the root hash for a hash tree.
    target_hash: Option<String>,
}

/// A hash the list states about data that is not patched (`move`, `stash`).
struct Check {
    what: &'static str,
    pieces: Vec<Piece>,
    hash: String,
}

fn sha1_hex(data: &[u8]) -> String {
    Sha1::digest(data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// New data
// ---------------------------------------------------------------------------

#[cfg(any(feature = "brotli", feature = "lzma"))]
struct Decoder {
    dec: Box<dyn compcol::Decoder + Send>,
    name: &'static str,
    /// Compressed bytes not yet consumed.
    input: Vec<u8>,
    in_pos: usize,
    /// Next compressed offset to read from the device.
    src_pos: u64,
    finishing: bool,
    done: bool,
    /// Decoded bytes not yet handed out.
    stage: Vec<u8>,
    stage_pos: usize,
    /// Decompressed offset of `stage[stage_pos]`.
    out_pos: u64,
}

#[cfg(any(feature = "brotli", feature = "lzma"))]
impl Decoder {
    fn restart(&mut self) {
        self.dec.reset();
        self.input.clear();
        self.in_pos = 0;
        self.src_pos = 0;
        self.finishing = false;
        self.done = false;
        self.stage.clear();
        self.stage_pos = 0;
        self.out_pos = 0;
    }

    /// Decode more output into the stage; false at the end of the stream.
    fn refill(&mut self, dev: &mut dyn BlockDevice) -> Result<bool> {
        use compcol::Status;
        if self.done {
            return Ok(false);
        }
        let mut window = 1usize << 16;
        loop {
            if !self.finishing && self.in_pos == self.input.len() {
                let left = dev.total_size().saturating_sub(self.src_pos);
                if left == 0 {
                    self.finishing = true;
                } else {
                    let n = left.min(1 << 16) as usize;
                    self.input.resize(n, 0);
                    dev.read_at(self.src_pos, &mut self.input)?;
                    self.src_pos += n as u64;
                    self.in_pos = 0;
                }
            }
            self.stage.resize(window, 0);
            self.stage_pos = 0;
            let (p, status) = if self.finishing {
                self.dec.finish(&mut self.stage)
            } else {
                self.dec.decode(&self.input[self.in_pos..], &mut self.stage)
            }
            .map_err(|e| invalid(&format!("{} new data: {e}", self.name)))?;
            self.in_pos += p.consumed;
            self.stage.truncate(p.written);
            match status {
                Status::StreamEnd => {
                    self.done = true;
                    return Ok(p.written > 0);
                }
                _ if p.written > 0 => return Ok(true),
                _ if self.finishing => {
                    return Err(invalid(&format!(
                        "{} new data: truncated stream",
                        self.name
                    )));
                }
                Status::OutputFull if p.consumed == 0 => {
                    // The codec needs more room for its next step.
                    if window >= 1 << 24 {
                        return Err(invalid("new data decoder made no progress"));
                    }
                    window *= 2;
                }
                _ => {}
            }
        }
    }

    /// Read decompressed bytes at `pos`; restarts when `pos` lies behind.
    fn read_at(&mut self, dev: &mut dyn BlockDevice, pos: u64, buf: &mut [u8]) -> Result<()> {
        if pos < self.out_pos {
            self.restart();
        }
        let mut filled = 0;
        while filled < buf.len() {
            if self.stage_pos == self.stage.len() && !self.refill(dev)? {
                return Err(invalid("new data stream is shorter than the list needs"));
            }
            let avail = &self.stage[self.stage_pos..];
            let skip = (pos + filled as u64).saturating_sub(self.out_pos);
            if skip > 0 {
                let n = skip.min(avail.len() as u64) as usize;
                self.stage_pos += n;
                self.out_pos += n as u64;
                continue;
            }
            let n = avail.len().min(buf.len() - filled);
            buf[filled..filled + n].copy_from_slice(&avail[..n]);
            self.stage_pos += n;
            self.out_pos += n as u64;
            filled += n;
        }
        Ok(())
    }
}

enum NewData {
    Missing,
    Plain(Box<dyn BlockDevice>),
    #[cfg(any(feature = "brotli", feature = "lzma"))]
    Compressed {
        dev: Box<dyn BlockDevice>,
        dec: Decoder,
        /// Everything decoded so far, when the stream is small enough.
        cache: Option<Vec<u8>>,
    },
}

impl NewData {
    fn open(
        dev: Option<Box<dyn BlockDevice>>,
        compression: Option<NewDataCompression>,
        bytes: u64,
    ) -> Result<Self> {
        let Some(mut dev) = dev else {
            return Ok(NewData::Missing);
        };
        let compression = match compression {
            Some(c) => c,
            None if dev.total_size() == bytes => NewDataCompression::None,
            None => {
                // LZMA-alone: properties byte 0x5d and a dictionary size
                // with a zero low byte; brotli has no signature.
                let mut head = [0u8; 2];
                if dev.total_size() >= 13 {
                    dev.read_at(0, &mut head)?;
                }
                if head == [0x5d, 0x00] {
                    NewDataCompression::Lzma
                } else {
                    NewDataCompression::Brotli
                }
            }
        };
        match compression {
            NewDataCompression::None => Ok(NewData::Plain(dev)),
            NewDataCompression::Brotli => Self::compressed(dev, bytes, true),
            NewDataCompression::Lzma => Self::compressed(dev, bytes, false),
        }
    }

    #[allow(unused_variables)]
    fn compressed(dev: Box<dyn BlockDevice>, bytes: u64, brotli: bool) -> Result<Self> {
        use crate::compression::Algo;
        let algo = if brotli { Algo::Brotli } else { Algo::Lzma };
        #[cfg(feature = "brotli")]
        if brotli {
            use compcol::Algorithm;
            return Ok(Self::with_decoder(
                dev,
                bytes,
                Box::new(compcol::brotli::Brotli::decoder()),
                "brotli",
            ));
        }
        #[cfg(feature = "lzma")]
        if !brotli {
            use compcol::Algorithm;
            return Ok(Self::with_decoder(
                dev,
                bytes,
                Box::new(compcol::lzma::Lzma::decoder()),
                "lzma",
            ));
        }
        Err(Error::Unsupported(format!(
            "android-block-ota: {} new data needs fstool built with `--features {}`",
            algo.name(),
            algo.name()
        )))
    }

    #[cfg(any(feature = "brotli", feature = "lzma"))]
    fn with_decoder(
        dev: Box<dyn BlockDevice>,
        bytes: u64,
        dec: Box<dyn compcol::Decoder + Send>,
        name: &'static str,
    ) -> Self {
        NewData::Compressed {
            dev,
            dec: Decoder {
                dec,
                name,
                input: Vec::new(),
                in_pos: 0,
                src_pos: 0,
                finishing: false,
                done: false,
                stage: Vec::new(),
                stage_pos: 0,
                out_pos: 0,
            },
            cache: (bytes <= NEW_DATA_CACHE).then(Vec::new),
        }
    }

    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> Result<()> {
        match self {
            NewData::Missing => Err(Error::InvalidArgument(
                "android-block-ota: the list needs the new data file (open_with)".into(),
            )),
            NewData::Plain(dev) => {
                if pos
                    .checked_add(buf.len() as u64)
                    .is_none_or(|end| end > dev.total_size())
                {
                    return Err(invalid("new data file is shorter than the list needs"));
                }
                dev.read_at(pos, buf)
            }
            #[cfg(any(feature = "brotli", feature = "lzma"))]
            NewData::Compressed { dev, dec, cache } => {
                let Some(cache) = cache else {
                    return dec.read_at(dev.as_mut(), pos, buf);
                };
                // Grow the cache up to the end of the request.
                let end = pos as usize + buf.len();
                if cache.len() < end {
                    let have = cache.len();
                    cache.resize(end, 0);
                    let got = dec.read_at(dev.as_mut(), have as u64, &mut cache[have..end]);
                    if got.is_err() {
                        cache.truncate(have);
                    }
                    got?;
                }
                buf.copy_from_slice(&cache[pos as usize..end]);
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The device
// ---------------------------------------------------------------------------

/// The image a block-based OTA produces.
pub struct BlockOta {
    version: u32,
    total_blocks: u64,
    stash_entries: u64,
    max_stash_blocks: u64,
    commands: Vec<Command>,
    map: ExtentMap,
    recipes: Vec<Recipe>,
    checks: Vec<Check>,
    /// Blocks of the new-data stream the list consumes.
    new_blocks: u64,
    needs_source: bool,
    size: u64,
    new_data: NewData,
    patch_data: Option<Box<dyn BlockDevice>>,
    source: Option<Box<dyn BlockDevice>>,
    results: Vec<(u32, Arc<Vec<u8>>)>,
    cursor: u64,
}

impl std::fmt::Debug for BlockOta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockOta")
            .field("version", &self.version)
            .field("size", &self.size)
            .field("commands", &self.commands.len())
            .finish()
    }
}

/// Whether the device holds a transfer list: a version line (1-4), numeric
/// header lines and a known first command.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let n = dev.total_size().min(512) as usize;
    let mut head = vec![0; n];
    dev.read_at(0, &mut head)?;
    let Ok(text) = std::str::from_utf8(&head[..head.iter().position(|&b| b >= 0x80).unwrap_or(n)])
    else {
        return Ok(false);
    };
    let mut lines = text.split('\n');
    let version = match lines.next() {
        Some("1") => 1,
        Some("2") => 2,
        Some("3") => 3,
        Some("4") => 4,
        _ => return Ok(false),
    };
    let numeric = if version == 1 { 1 } else { 3 };
    for _ in 0..numeric {
        match lines.next() {
            Some(l) if !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()) => {}
            _ => return Ok(false),
        }
    }
    // A list without commands is still a list, if it ends right there.
    let Some(first) = lines.next() else {
        return Ok(true);
    };
    let word = first.split(' ').next().unwrap_or("");
    Ok(first.is_empty() && lines.next().is_none()
        || matches!(
            word,
            "erase"
                | "zero"
                | "new"
                | "move"
                | "bsdiff"
                | "imgdiff"
                | "stash"
                | "free"
                | "compute_hash_tree"
                | "abort"
        ))
}

/// Open a transfer list alone. Enough for its commands, and for the image
/// when it only erases and zeroes; see [`open_with`].
pub fn open(transfer_list: Box<dyn BlockDevice>) -> Result<BlockOta> {
    open_with(transfer_list, Options::default())
}

/// Open a transfer list with its new data, patch data and source image.
pub fn open_with(mut transfer_list: Box<dyn BlockDevice>, options: Options) -> Result<BlockOta> {
    let len = transfer_list.total_size();
    if len > MAX_LIST {
        return Err(invalid("transfer list too large"));
    }
    let mut raw = vec![0; len as usize];
    transfer_list.read_at(0, &mut raw)?;
    let text = std::str::from_utf8(&raw).map_err(|_| invalid("transfer list is not text"))?;
    let (header, commands) = parse_list(text)?;

    let mut source = options.source;
    let source_blocks = source.as_mut().map_or(0, |s| s.total_size() / BLOCK_SIZE);
    let mut map = ExtentMap::default();
    map.set(0, source_blocks, Ref::Source(0));
    let mut end_block = source_blocks;
    let mut stashes: HashMap<&str, Vec<Piece>> = HashMap::new();
    let mut recipes: Vec<Recipe> = Vec::new();
    let mut checks: Vec<Check> = Vec::new();
    let mut new_blocks = 0u64;
    let mut needs_source = false;
    let mut kept = 0usize;
    let mut keep = |pieces: &[Piece]| -> Result<()> {
        kept = kept.saturating_add(pieces.len());
        if kept > MAX_PIECES {
            return Err(unsupported("transfer list too fragmented"));
        }
        Ok(())
    };

    // Assemble the source buffer of a move or patch command.
    let load = |map: &ExtentMap,
                stashes: &HashMap<&str, Vec<Piece>>,
                spec: &SourceSpec|
     -> Result<Vec<Piece>> {
        let simple = spec.positions.is_none() && spec.stashes.is_empty();
        if simple {
            let ranges = spec
                .ranges
                .as_ref()
                .ok_or_else(|| invalid("source spec without blocks"))?;
            if ranges.blocks() != spec.blocks {
                return Err(invalid("source ranges do not match the block count"));
            }
            return Ok(map.get_ranges(ranges));
        }
        let mut buffer = ExtentMap::default();
        let whole = RangeSet(vec![(0, spec.blocks)]);
        let mut place = |positions: &RangeSet, pieces: &[Piece]| -> Result<()> {
            let have: u64 = pieces.iter().map(|p| p.blocks).sum();
            if positions.blocks() != have || positions.end() > spec.blocks {
                return Err(invalid("source positions do not match their blocks"));
            }
            buffer.set_ranges(positions, pieces);
            Ok(())
        };
        if let Some(ranges) = &spec.ranges {
            let pieces = map.get_ranges(ranges);
            place(spec.positions.as_ref().unwrap_or(&whole), &pieces)?;
        }
        for (id, positions) in &spec.stashes {
            let pieces = stashes
                .get(id.as_str())
                .ok_or_else(|| invalid("command uses a stash that was never saved"))?;
            place(positions, pieces)?;
        }
        let mut out = Vec::new();
        buffer.get(0, spec.blocks, &mut out);
        Ok(out)
    };
    let uses_source = |pieces: &[Piece]| pieces.iter().any(|p| matches!(p.r, Ref::Source(_)));

    for cmd in &commands {
        match cmd {
            Command::Erase(r) | Command::Zero(r) => {
                for &(s, e) in &r.0 {
                    map.set(s, e - s, Ref::Zero);
                }
                end_block = end_block.max(r.end());
            }
            Command::New(r) => {
                for &(s, e) in &r.0 {
                    map.set(s, e - s, Ref::New(new_blocks));
                    new_blocks += e - s;
                }
                if new_blocks > MAX_BLOCK {
                    return Err(invalid("the list consumes too much new data"));
                }
                end_block = end_block.max(r.end());
            }
            Command::Move {
                hash,
                target,
                source: spec,
            } => {
                let pieces = load(&map, &stashes, spec)?;
                if target.blocks() != spec.blocks {
                    return Err(invalid("move source and target differ in size"));
                }
                needs_source |= uses_source(&pieces);
                map.set_ranges(target, &pieces);
                end_block = end_block.max(target.end());
                if let Some(hash) = hash {
                    keep(&pieces)?;
                    checks.push(Check {
                        what: "move",
                        pieces,
                        hash: hash.clone(),
                    });
                }
            }
            Command::Patch {
                kind,
                offset,
                length,
                source_hash,
                target_hash,
                target,
                source: spec,
            } => {
                let pieces = load(&map, &stashes, spec)?;
                needs_source |= uses_source(&pieces);
                keep(&pieces)?;
                let id = u32::try_from(recipes.len())
                    .map_err(|_| unsupported("too many patch commands"))?;
                recipes.push(Recipe {
                    kind: RecipeKind::Patch {
                        kind: *kind,
                        offset: *offset,
                        length: *length,
                    },
                    source: pieces,
                    source_blocks: spec.blocks,
                    target_blocks: target.blocks(),
                    source_hash: source_hash.clone(),
                    target_hash: target_hash.clone(),
                });
                let mut done = 0;
                for &(s, e) in &target.0 {
                    map.set(s, e - s, Ref::Recipe(id, done));
                    done += e - s;
                }
                end_block = end_block.max(target.end());
            }
            Command::Stash { id, ranges } => {
                let pieces = map.get_ranges(ranges);
                needs_source |= uses_source(&pieces);
                keep(&pieces)?;
                if header.version >= 3 {
                    keep(&pieces)?;
                    checks.push(Check {
                        what: "stash",
                        pieces: pieces.clone(),
                        hash: id.clone(),
                    });
                }
                stashes.insert(id.as_str(), pieces);
            }
            Command::Free { id } => {
                stashes.remove(id.as_str());
            }
            Command::ComputeHashTree {
                tree,
                data,
                algorithm,
                salt,
                root_hash,
            } => {
                let sha1 = match algorithm.as_str() {
                    "sha1" => true,
                    "sha256" => false,
                    other => {
                        return Err(unsupported(&format!("hash tree algorithm {other:?}")));
                    }
                };
                let pieces = map.get_ranges(data);
                needs_source |= uses_source(&pieces);
                keep(&pieces)?;
                let id = u32::try_from(recipes.len())
                    .map_err(|_| unsupported("too many patch commands"))?;
                recipes.push(Recipe {
                    kind: RecipeKind::HashTree {
                        sha1,
                        salt: salt.clone(),
                    },
                    source: pieces,
                    source_blocks: data.blocks(),
                    target_blocks: tree.blocks(),
                    source_hash: None,
                    target_hash: Some(root_hash.clone()),
                });
                let mut done = 0;
                for &(s, e) in &tree.0 {
                    map.set(s, e - s, Ref::Recipe(id, done));
                    done += e - s;
                }
                end_block = end_block.max(tree.end());
            }
        }
    }
    drop(stashes);
    let new_bytes = new_blocks
        .checked_mul(BLOCK_SIZE)
        .ok_or_else(|| invalid("new data size overflow"))?;
    Ok(BlockOta {
        version: header.version,
        total_blocks: header.total_blocks,
        stash_entries: header.stash_entries,
        max_stash_blocks: header.max_stash_blocks,
        commands,
        map,
        recipes,
        checks,
        new_blocks,
        needs_source,
        // `end_block` is bounded by MAX_BLOCK.
        size: end_block * BLOCK_SIZE,
        new_data: NewData::open(options.new_data, options.new_data_compression, new_bytes)?,
        patch_data: options.patch_data,
        source,
        results: Vec::new(),
        cursor: 0,
    })
}

/// Apply an `IMGDIFF2` patch: bsdiff over raw chunks, and over the inflated
/// form of DEFLATE chunks, which are then recompressed exactly as zlib would.
fn imgpatch(old: &[u8], patch: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let bad = || invalid("truncated imgdiff patch");
    if patch.get(..8) != Some(b"IMGDIFF2") {
        return Err(invalid("bad imgdiff magic"));
    }
    let u32_at = |at: usize| -> Result<u32> {
        let b = at
            .checked_add(4)
            .and_then(|e| patch.get(at..e))
            .ok_or_else(bad)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let u64_at = |at: usize| -> Result<usize> {
        let (lo, hi) = (u32_at(at)?, u32_at(at + 4)?);
        usize::try_from(u64::from(lo) | u64::from(hi) << 32).map_err(|_| bad())
    };
    let old_part = |start: usize, len: usize| {
        start
            .checked_add(len)
            .and_then(|end| old.get(start..end))
            .ok_or_else(|| invalid("imgdiff chunk outside the source"))
    };
    let chunks = u32_at(8)?;
    let mut pos = 12usize;
    let mut out: Vec<u8> = Vec::new();
    for _ in 0..chunks {
        let ty = u32_at(pos)?;
        pos += 4;
        let room = (max_out - out.len()) as u64;
        match ty {
            0 => {
                let (start, len, off) = (u64_at(pos)?, u64_at(pos + 8)?, u64_at(pos + 16)?);
                pos += 24;
                let p = patch.get(off..).ok_or_else(bad)?;
                out.extend(bspatch::bspatch(old_part(start, len)?, p, room)?);
            }
            3 => {
                let len = u32_at(pos)? as usize;
                pos += 4;
                let raw = pos
                    .checked_add(len)
                    .and_then(|e| patch.get(pos..e))
                    .ok_or_else(bad)?;
                if len as u64 > room {
                    return Err(invalid("imgdiff output exceeds the target"));
                }
                out.extend_from_slice(raw);
                pos += len;
            }
            2 => {
                let (start, len, off) = (u64_at(pos)?, u64_at(pos + 8)?, u64_at(pos + 16)?);
                let (expanded_len, target_len) = (u64_at(pos + 24)?, u64_at(pos + 32)?);
                let param = |i: usize| u32_at(pos + 40 + 4 * i).map(|v| v as i32);
                let (level, method, window_bits, mem_level, strategy) =
                    (param(0)?, param(1)?, param(2)?, param(3)?, param(4)?);
                pos += 60;
                if expanded_len as u64 > MAX_PATCH_BYTES || target_len as u64 > MAX_PATCH_BYTES {
                    return Err(unsupported("imgdiff chunk larger than 1 GiB"));
                }
                if method != 8 || window_bits != -15 {
                    return Err(unsupported("imgdiff chunk is not a raw DEFLATE stream"));
                }
                let expanded = if expanded_len == 0 {
                    Vec::new()
                } else {
                    let (data, _) = deflate::inflate(old_part(start, len)?, expanded_len)?;
                    if data.len() != expanded_len {
                        // A short stream means bonus data, which only
                        // recovery-from-boot patches carry.
                        return Err(invalid("imgdiff source chunk inflates short"));
                    }
                    data
                };
                let p = patch.get(off..).ok_or_else(bad)?;
                let plain = bspatch::bspatch(&expanded, p, target_len as u64)?;
                if plain.len() != target_len {
                    return Err(invalid("imgdiff chunk has the wrong expanded size"));
                }
                let packed = zdeflate::deflate(&plain, level, mem_level, strategy)?;
                if packed.len() as u64 > room {
                    return Err(invalid("imgdiff output exceeds the target"));
                }
                out.extend_from_slice(&packed);
            }
            other => {
                return Err(unsupported(&format!("imgdiff chunk type {other}")));
            }
        }
    }
    Ok(out)
}

/// dm-verity hash tree over `data` (whole blocks), levels top first, and
/// its root hash.
fn hash_tree(data: &[u8], sha1: bool, salt: &[u8]) -> (Vec<u8>, String) {
    let bs = BLOCK_SIZE as usize;
    let digest = |block: &[u8], out: &mut [u8]| -> usize {
        if sha1 {
            let mut h = Sha1::new();
            h.update(salt);
            h.update(block);
            out[..20].copy_from_slice(h.finalize().as_ref());
            20
        } else {
            let mut h = Sha256::new();
            h.update(salt);
            h.update(block);
            out[..32].copy_from_slice(h.finalize().as_ref());
            32
        }
    };
    // Digests occupy power-of-two slots (SHA-1 is padded to 32 bytes).
    let slot = 32;
    let level_of = |input: &[u8]| {
        let entries = input.len() / bs;
        let mut level = vec![0u8; (entries * slot).div_ceil(bs) * bs];
        for (i, block) in input.chunks_exact(bs).enumerate() {
            digest(block, &mut level[i * slot..(i + 1) * slot]);
        }
        level
    };
    let mut levels = vec![level_of(data)];
    while let Some(last) = levels.last()
        && last.len() > bs
    {
        let next = level_of(last);
        levels.push(next);
    }
    let mut root = [0u8; 32];
    let n = digest(levels.last().map_or(&[], |l| l.as_slice()), &mut root);
    let root = root[..n].iter().map(|b| format!("{b:02x}")).collect();
    let mut out = Vec::new();
    for level in levels.iter().rev() {
        out.extend_from_slice(level);
    }
    (out, root)
}

impl BlockOta {
    /// Transfer list version, 1-4.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The "total blocks written" header field.
    pub fn total_blocks(&self) -> u64 {
        self.total_blocks
    }

    /// Header fields of version 2+: simultaneous stash entries and blocks.
    pub fn stash_limits(&self) -> (u64, u64) {
        (self.stash_entries, self.max_stash_blocks)
    }

    /// The parsed commands, in list order.
    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    /// Blocks of the new-data stream the list consumes.
    pub fn new_data_blocks(&self) -> u64 {
        self.new_blocks
    }

    /// Whether the result depends on the source image (an incremental OTA).
    pub fn needs_source(&self) -> bool {
        self.needs_source
    }

    fn read_ref(&mut self, r: Ref, offset: u64, buf: &mut [u8], depth: u32) -> Result<()> {
        match r {
            Ref::Zero => buf.fill(0),
            Ref::Source(b) => {
                let src = self.source.as_mut().ok_or_else(|| {
                    Error::InvalidArgument(
                        "android-block-ota: the list needs the source image (open_with)".into(),
                    )
                })?;
                src.read_at(b * BLOCK_SIZE + offset, buf)?;
            }
            Ref::New(b) => self.new_data.read_at(b * BLOCK_SIZE + offset, buf)?,
            Ref::Recipe(id, b) => {
                let data = self.result(id, depth)?;
                let start = usize::try_from(b * BLOCK_SIZE + offset)
                    .ok()
                    .filter(|s| s.checked_add(buf.len()).is_some_and(|e| e <= data.len()))
                    .ok_or_else(|| invalid("patch result is shorter than its target"))?;
                buf.copy_from_slice(&data[start..start + buf.len()]);
            }
        }
        Ok(())
    }

    /// Materialize a list of pieces.
    fn read_pieces(&mut self, pieces: &[Piece], depth: u32) -> Result<Vec<u8>> {
        let blocks: u64 = pieces.iter().map(|p| p.blocks).sum();
        let len = blocks
            .checked_mul(BLOCK_SIZE)
            .filter(|&l| l <= MAX_PATCH_BYTES)
            .ok_or_else(|| unsupported("command larger than 1 GiB"))? as usize;
        let mut buf = vec![0u8; len];
        let mut pos = 0usize;
        for p in pieces {
            let n = (p.blocks * BLOCK_SIZE) as usize;
            self.read_ref(p.r, 0, &mut buf[pos..pos + n], depth)?;
            pos += n;
        }
        Ok(buf)
    }

    /// The output of a recipe, computed once and kept for a while.
    fn result(&mut self, id: u32, depth: u32) -> Result<Arc<Vec<u8>>> {
        if let Some(i) = self.results.iter().position(|(rid, _)| *rid == id) {
            let hit = self.results.remove(i);
            let data = hit.1.clone();
            self.results.push(hit);
            return Ok(data);
        }
        if depth >= MAX_DEPTH {
            return Err(unsupported("patch results nest too deeply"));
        }
        let (pieces, target_blocks) = {
            let r = self
                .recipes
                .get(id as usize)
                .ok_or_else(|| invalid("internal recipe index"))?;
            (r.source.clone(), r.target_blocks)
        };
        let want = target_blocks
            .checked_mul(BLOCK_SIZE)
            .filter(|&l| l <= MAX_PATCH_BYTES)
            .ok_or_else(|| unsupported("command larger than 1 GiB"))? as usize;
        let source = self.read_pieces(&pieces, depth + 1)?;
        let recipe = &self.recipes[id as usize];
        if source.len() as u64 != recipe.source_blocks * BLOCK_SIZE {
            return Err(invalid("source buffer does not match its block count"));
        }
        if let Some(h) = &recipe.source_hash
            && sha1_hex(&source) != *h
        {
            return Err(invalid(
                "patch source hash mismatch (wrong source image for this OTA)",
            ));
        }
        let out = match &recipe.kind {
            RecipeKind::Patch {
                kind,
                offset,
                length,
            } => {
                let dev = self.patch_data.as_mut().ok_or_else(|| {
                    Error::InvalidArgument(
                        "android-block-ota: the list needs the patch data file (open_with)".into(),
                    )
                })?;
                if offset
                    .checked_add(*length)
                    .is_none_or(|end| end > dev.total_size())
                {
                    return Err(invalid("patch lies outside the patch data"));
                }
                if *length > MAX_PATCH_BYTES {
                    return Err(unsupported("patch larger than 1 GiB"));
                }
                let mut patch = vec![0u8; *length as usize];
                dev.read_at(*offset, &mut patch)?;
                let out = match kind {
                    PatchKind::Bsdiff => bspatch::bspatch(&source, &patch, want as u64)?,
                    PatchKind::Imgdiff => imgpatch(&source, &patch, want)?,
                };
                if out.len() != want {
                    return Err(invalid("patch result does not fill its target"));
                }
                if let Some(h) = &recipe.target_hash
                    && sha1_hex(&out) != *h
                {
                    return Err(invalid("patch result hash mismatch"));
                }
                out
            }
            RecipeKind::HashTree { sha1, salt } => {
                let (tree, root) = hash_tree(&source, *sha1, salt);
                if tree.len() != want {
                    return Err(invalid("hash tree does not fill its target"));
                }
                if recipe.target_hash.as_deref() != Some(root.as_str()) {
                    return Err(invalid("hash tree root mismatch"));
                }
                tree
            }
        };
        let out = Arc::new(out);
        if self.results.len() >= RESULT_CACHE {
            self.results.remove(0);
        }
        self.results.push((id, out.clone()));
        Ok(out)
    }

    /// Check every hash the list states: sources and results of all patch
    /// commands, the data of `move` and `stash` commands (version 3+) and
    /// hash tree roots. Reads the whole update.
    pub fn verify(&mut self) -> Result<()> {
        for id in 0..self.recipes.len() as u32 {
            self.result(id, 0)?;
        }
        let checks = std::mem::take(&mut self.checks);
        let mut outcome = Ok(());
        for c in &checks {
            match self.read_pieces(&c.pieces, 0) {
                Ok(data) if sha1_hex(&data) == c.hash => {}
                Ok(_) => {
                    outcome = Err(invalid(&format!(
                        "{} data hash mismatch (wrong source image for this OTA)",
                        c.what
                    )));
                    break;
                }
                Err(e) => {
                    outcome = Err(e);
                    break;
                }
            }
        }
        self.checks = checks;
        outcome
    }
}

impl BlockDevice for BlockOta {
    fn block_size(&self) -> u32 {
        BLOCK_SIZE as u32
    }

    fn total_size(&self) -> u64 {
        self.size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        let (len, size) = (buf.len() as u64, self.size);
        if offset.checked_add(len).is_none_or(|e| e > size) {
            return Err(Error::OutOfBounds { offset, len, size });
        }
        let mut pieces = Vec::new();
        while !buf.is_empty() {
            let block = offset / BLOCK_SIZE;
            let within = offset % BLOCK_SIZE;
            let blocks = (within + buf.len() as u64).div_ceil(BLOCK_SIZE);
            pieces.clear();
            self.map.get(block, blocks, &mut pieces);
            let Some(&first) = pieces.first() else {
                return Err(invalid("internal extent map"));
            };
            let n = (first.blocks * BLOCK_SIZE - within).min(buf.len() as u64) as usize;
            let (part, rest) = buf.split_at_mut(n);
            self.read_ref(first.r, within, part, 0)?;
            offset += n as u64;
            buf = rest;
        }
        Ok(())
    }
}

impl Read for BlockOta {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.size.saturating_sub(self.cursor).min(buf.len() as u64) as usize;
        if n != 0 {
            self.read_at(self.cursor, &mut buf[..n])
                .map_err(io::Error::other)?;
            self.cursor += n as u64;
        }
        Ok(n)
    }
}

impl Seek for BlockOta {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.cursor = match pos {
            SeekFrom::Start(pos) => Some(pos),
            SeekFrom::Current(n) => self.cursor.checked_add_signed(n),
            SeekFrom::End(n) => self.size.checked_add_signed(n),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid seek"))?;
        Ok(self.cursor)
    }
}

impl Write for BlockOta {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only OTA image",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_sets_parse() {
        let r = RangeSet::parse("4,10,20,30,35").unwrap();
        assert_eq!(r.0, [(10, 20), (30, 35)]);
        assert_eq!((r.blocks(), r.end()), (15, 35));
        for bad in [
            "", "0", "2,5", "3,1,2,3", "2,5,5", "2,6,5", "2,a,b", "4,1,2",
        ] {
            assert!(RangeSet::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn extent_map_splits_and_merges_views() {
        let mut m = ExtentMap::default();
        m.set(0, 100, Ref::Source(0));
        m.set(10, 5, Ref::New(7));
        m.set(50, 10, Ref::Zero);
        let mut out = Vec::new();
        m.get(8, 50, &mut out);
        let got: Vec<_> = out.iter().map(|p| (p.blocks, p.r)).collect();
        assert_eq!(
            got,
            [
                (2, Ref::Source(8)),
                (5, Ref::New(7)),
                (35, Ref::Source(15)),
                (8, Ref::Zero)
            ]
        );
        // Copy a region over another through pieces.
        let pieces = m.get_ranges(&RangeSet(vec![(12, 16), (98, 102)]));
        m.set_ranges(&RangeSet(vec![(200, 203), (0, 5)]), &pieces);
        let mut out = Vec::new();
        m.get(200, 3, &mut out);
        m.get(0, 6, &mut out);
        let got: Vec<_> = out.iter().map(|p| (p.blocks, p.r)).collect();
        assert_eq!(
            got,
            [
                (3, Ref::New(9)),
                (1, Ref::Source(15)),
                (2, Ref::Source(98)),
                (2, Ref::Zero),
                (1, Ref::Source(5))
            ]
        );
    }

    #[test]
    fn source_specs_parse() {
        let spec = |s: &str| {
            Tokens {
                it: s.split_ascii_whitespace(),
            }
            .source()
        };
        let s = spec("5 2,10,15").unwrap();
        assert_eq!(
            (s.blocks, s.positions.is_none(), s.stashes.len()),
            (5, true, 0)
        );
        let s = spec("6 - 3:2,0,4 abc:2,4,6").unwrap();
        assert!(s.ranges.is_none());
        assert_eq!(s.stashes[1].0, "abc");
        let s = spec("8 2,20,24 2,0,4 7:2,4,8").unwrap();
        assert_eq!(s.positions.unwrap().0, [(0, 4)]);
        assert_eq!(s.stashes[0].1.0, [(4, 8)]);
        assert!(spec("8").is_err());
        assert!(spec("8 - junk").is_err());
    }
}
