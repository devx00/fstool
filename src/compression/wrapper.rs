//! Whole-file ("wrapper") decompressors: the streams a compressed image
//! or archive is shipped in (`disk.img.gz`, `rootfs.lz4`, `fw.bin.lz`, …),
//! as opposed to the bare blocks a filesystem stores.
//!
//! [`reader`] turns any `Read` into a `Read` of the decoded bytes:
//!
//! - gzip / zlib / xz / bzip2 / zstd / `.lzma` / `.Z` / brotli: the
//!   `compcol` stream decoder, driven by [`DecodeReader`]. compcol's
//!   decoders already walk concatenated members / streams / frames
//!   (gzip, xz with stream padding, bzip2, zstd with skippable frames).
//! - LZ4: [`Lz4Reader`] — compcol's frame decoder (concatenated and
//!   skippable frames) plus the *legacy* format (`lz4 -l`, what the Linux
//!   kernel build writes), which compcol does not read, in any order.
//! - lzip: [`LzipReader`] — the member framing (header, CRC-32 / size
//!   trailer, v0 and v1, multi-member) around compcol's LZMA decoder.
//!
//! Input is pulled through a small refillable buffer, so nothing but the
//! caller's output is ever held whole. Bytes after the last complete
//! stream are ignored, as `gzip` / `lzip` / `bzip2` do: firmware blobs
//! are routinely padded.

use super::Algo;
use crate::Result;
use std::io::Read;

/// Wrap `r` in the whole-stream decoder for `algo`.
pub(super) fn reader<'a, R: Read + 'a>(algo: Algo, r: R) -> Result<Box<dyn Read + 'a>> {
    match algo {
        #[cfg(feature = "gzip")]
        Algo::Gzip => Ok(cc::<compcol::gzip::Gzip, _>(r)),
        #[cfg(feature = "gzip")]
        Algo::Zlib => Ok(cc::<compcol::zlib::Zlib, _>(r)),
        #[cfg(feature = "xz")]
        Algo::Xz => Ok(cc::<compcol::xz::Xz, _>(r)),
        #[cfg(feature = "bzip2")]
        Algo::Bzip2 => Ok(cc::<compcol::bzip2::Bzip2, _>(r)),
        #[cfg(feature = "zstd")]
        Algo::Zstd => Ok(cc::<compcol::zstd::Zstd, _>(r)),
        #[cfg(feature = "compress")]
        Algo::Compress => Ok(cc::<compcol::lzw::Lzw, _>(r)),
        #[cfg(feature = "brotli")]
        Algo::Brotli => Ok(cc::<compcol::brotli::Brotli, _>(r)),
        // The dictionary is allocated as output is produced, so the
        // caller's output limit bounds it; accept whatever the header
        // declares rather than compcol's 64 MiB default.
        #[cfg(feature = "lzma")]
        Algo::Lzma => Ok(Box::new(DecodeReader::new(
            compcol::lzma::Decoder::with_config(compcol::lzma::DecoderConfig::with_max_dict_size(
                compcol::lzma::MAX_DICT_SIZE,
            )),
            r,
            "lzma",
        ))),
        #[cfg(feature = "lz4")]
        Algo::Lz4 => Ok(Box::new(Lz4Reader::new(r))),
        #[cfg(feature = "lzip")]
        Algo::Lzip => Ok(Box::new(LzipReader::new(r))),
        // fstool's own LZO frame: no compcol stream decoder to drive.
        Algo::Lzo => super::make_reader(Algo::Lzo, r),
        #[allow(unreachable_patterns)]
        _ => Err(super::disabled(algo)),
    }
}

#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "bzip2",
    feature = "zstd",
    feature = "compress",
    feature = "brotli"
))]
fn cc<'a, A: compcol::Algorithm, R: Read + 'a>(r: R) -> Box<dyn Read + 'a>
where
    A::Decoder: 'a,
{
    Box::new(DecodeReader::new(A::decoder(), r, A::NAME))
}

#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "lzma",
    feature = "lz4",
    feature = "zstd",
    feature = "bzip2",
    feature = "compress",
    feature = "brotli"
))]
mod engine {
    use compcol::{Decoder, Status};
    use std::io::{self, Read};

    /// Input buffer size, and the output window a decoder is handed when
    /// the caller's own buffer is smaller.
    const CHUNK: usize = 64 * 1024;
    /// Ceiling for either buffer when a decoder asks for more room.
    const MAX_CHUNK: usize = 16 << 20;
    /// Consumed bytes kept behind the read position, so framing code can
    /// step back over what a decoder took past its stream's end.
    const KEEP: usize = 64;

    pub(super) fn bad(msg: String) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    pub(super) fn truncated(name: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("{name}: truncated stream"),
        )
    }

    /// A refillable window over a `Read`: lets a decoder leave input
    /// unconsumed (the bytes after a stream's end belong to the next
    /// member) and lets framing code peek at fixed-size headers.
    pub(super) struct Source<R> {
        inner: R,
        buf: Vec<u8>,
        pos: usize,
        end: usize,
        eof: bool,
        /// Bytes consumed since the start (lzip checks member sizes).
        #[cfg(feature = "lzip")]
        taken: u64,
    }

    impl<R: Read> Source<R> {
        pub(super) fn new(inner: R) -> Self {
            Self {
                inner,
                buf: vec![0; CHUNK],
                pos: 0,
                end: 0,
                eof: false,
                #[cfg(feature = "lzip")]
                taken: 0,
            }
        }

        /// Buffer at least `n` bytes if the input has them and return
        /// everything buffered; a shorter slice means end of input. The
        /// last [`KEEP`] consumed bytes stay in the buffer behind the
        /// read position.
        pub(super) fn fill(&mut self, n: usize) -> io::Result<&[u8]> {
            if self.end - self.pos < n {
                let from = self.pos - self.pos.min(KEEP);
                self.buf.copy_within(from..self.end, 0);
                self.end -= from;
                self.pos -= from;
                let need = self.pos.saturating_add(n);
                if self.buf.len() < need {
                    self.buf.resize(need, 0);
                }
                while self.end < need && !self.eof {
                    match self.inner.read(&mut self.buf[self.end..]) {
                        Ok(0) => self.eof = true,
                        Ok(k) => self.end += k,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            Ok(&self.buf[self.pos..self.end])
        }

        pub(super) fn consume(&mut self, n: usize) {
            let n = n.min(self.end - self.pos);
            self.pos += n;
            #[cfg(feature = "lzip")]
            {
                self.taken += n as u64;
            }
        }

        #[cfg(feature = "lzip")]
        pub(super) fn taken(&self) -> u64 {
            self.taken
        }

        /// `len` bytes starting `back` bytes *before* the read position
        /// (within the last [`KEEP`] consumed), if buffered.
        #[cfg(feature = "lzip")]
        pub(super) fn window(&self, back: usize, len: usize) -> Option<&[u8]> {
            let start = self.pos.checked_sub(back)?;
            let stop = start.checked_add(len).filter(|s| *s <= self.end)?;
            self.buf.get(start..stop)
        }

        /// Un-consume the last `back` bytes.
        #[cfg(feature = "lzip")]
        pub(super) fn rewind(&mut self, back: usize) {
            let back = back.min(self.pos);
            self.pos -= back;
            self.taken -= back as u64;
        }
    }

    /// Drives one compcol decoder from a [`Source`] into caller buffers.
    ///
    /// A caller buffer at least one window long is decoded into directly;
    /// a smaller one goes through `spill`, because a decoder may refuse an
    /// output slice too short for its next atomic step.
    pub(super) struct Pump {
        spill: Vec<u8>,
        pos: usize,
        end: usize,
        window: usize,
        /// Input bytes to have buffered before the next `decode` call.
        want: usize,
        ended: bool,
    }

    impl Pump {
        pub(super) fn new() -> Self {
            Self {
                spill: Vec::new(),
                pos: 0,
                end: 0,
                window: CHUNK,
                want: 1,
                ended: false,
            }
        }

        /// Ready the pump for another stream (the spill must be drained,
        /// which a `true` from [`run`](Self::run) guarantees).
        #[cfg(any(feature = "lz4", feature = "lzip"))]
        pub(super) fn restart(&mut self) {
            self.pos = 0;
            self.end = 0;
            self.want = 1;
            self.ended = false;
        }

        /// Produce the next decoded bytes into `out` (non-empty). Returns
        /// the count and whether the stream has ended with nothing left
        /// to hand out; never `(0, false)`.
        pub(super) fn run<D: Decoder, R: Read>(
            &mut self,
            dec: &mut D,
            src: &mut Source<R>,
            out: &mut [u8],
            name: &str,
        ) -> io::Result<(usize, bool)> {
            loop {
                if self.pos < self.end {
                    let n = out.len().min(self.end - self.pos);
                    out[..n].copy_from_slice(&self.spill[self.pos..self.pos + n]);
                    self.pos += n;
                    return Ok((n, self.ended && self.pos == self.end));
                }
                if self.ended {
                    return Ok((0, true));
                }
                let direct = out.len() >= self.window;
                if !direct && self.spill.len() < self.window {
                    self.spill.resize(self.window, 0);
                }
                let input = src.fill(self.want)?;
                let input_len = input.len();
                // No more input than last time: the source is exhausted.
                let starved = input_len < self.want;
                let dst: &mut [u8] = if direct { &mut *out } else { &mut self.spill };
                let (p, status) = if starved {
                    dec.finish(dst)
                } else {
                    dec.decode(input, dst)
                }
                .map_err(|e| bad(format!("{name}: {e}")))?;
                if !starved {
                    src.consume(p.consumed);
                }
                let end = matches!(status, Status::StreamEnd);
                self.ended = end;
                if p.written > 0 {
                    self.want = 1;
                    if direct {
                        return Ok((p.written, end));
                    }
                    self.pos = 0;
                    self.end = p.written.min(self.spill.len());
                    continue;
                }
                if end {
                    return Ok((0, true));
                }
                if starved {
                    return Err(truncated(name));
                }
                if p.consumed > 0 {
                    self.want = 1;
                    continue;
                }
                // No progress at all: the decoder wants a larger output
                // window, or more contiguous input.
                if matches!(status, Status::OutputFull) {
                    if self.window >= MAX_CHUNK {
                        return Err(bad(format!("{name}: decoder made no progress")));
                    }
                    self.window *= 2;
                } else {
                    if input_len >= MAX_CHUNK {
                        return Err(bad(format!("{name}: decoder made no progress")));
                    }
                    self.want = input_len + 1;
                }
            }
        }
    }
}

/// `Read` adapter over one compcol stream decoder.
#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "lzma",
    feature = "zstd",
    feature = "bzip2",
    feature = "compress",
    feature = "brotli"
))]
struct DecodeReader<D, R> {
    dec: D,
    src: engine::Source<R>,
    pump: engine::Pump,
    name: &'static str,
}

#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "lzma",
    feature = "zstd",
    feature = "bzip2",
    feature = "compress",
    feature = "brotli"
))]
impl<D: compcol::Decoder, R: Read> DecodeReader<D, R> {
    fn new(dec: D, r: R, name: &'static str) -> Self {
        Self {
            dec,
            src: engine::Source::new(r),
            pump: engine::Pump::new(),
            name,
        }
    }
}

#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "lzma",
    feature = "zstd",
    feature = "bzip2",
    feature = "compress",
    feature = "brotli"
))]
impl<D: compcol::Decoder, R: Read> Read for DecodeReader<D, R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let (n, _) = self
            .pump
            .run(&mut self.dec, &mut self.src, out, self.name)?;
        Ok(n)
    }
}

// ============================== LZ4 ==============================

#[cfg(feature = "lz4")]
type Lz4FrameDecoder = <compcol::lz4::frame::LZ4Frame as compcol::Algorithm>::Decoder;

/// LZ4 frame magic `0x184D2204`, little-endian on disk.
#[cfg(feature = "lz4")]
const LZ4_FRAME_MAGIC: u32 = 0x184D_2204;
/// Legacy-format magic (`lz4 -l`, Linux kernel images).
#[cfg(feature = "lz4")]
const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102;
/// Decoded size of every legacy block but the last.
#[cfg(feature = "lz4")]
const LZ4_LEGACY_BLOCK: usize = 8 << 20;
/// `LZ4_COMPRESSBOUND(LZ4_LEGACY_BLOCK)`: the largest legal block. A
/// larger "size" is the magic of whatever follows the legacy stream.
#[cfg(feature = "lz4")]
const LZ4_LEGACY_BOUND: usize = LZ4_LEGACY_BLOCK + LZ4_LEGACY_BLOCK / 255 + 16;

/// True for a magic that starts an LZ4 stream: a frame, a skippable
/// frame (`0x184D2A50..=0x184D2A5F`) or a legacy stream.
#[cfg(feature = "lz4")]
fn lz4_is_magic(v: u32) -> bool {
    v == LZ4_FRAME_MAGIC || v == LZ4_LEGACY_MAGIC || v & 0xFFFF_FFF0 == 0x184D_2A50
}

#[cfg(feature = "lz4")]
enum Lz4State {
    /// Between streams: the next four bytes decide what follows.
    Start,
    /// Inside a run of frames / skippable frames (compcol walks them).
    Frame(Box<Lz4FrameDecoder>),
    /// Inside a legacy stream; `blocks` once one block has been decoded.
    Legacy {
        blocks: bool,
    },
    Done,
}

/// Any concatenation of LZ4 frames, skippable frames and legacy streams.
#[cfg(feature = "lz4")]
struct Lz4Reader<R> {
    src: engine::Source<R>,
    pump: engine::Pump,
    state: Lz4State,
    /// The current decoded legacy block and how much of it was handed out.
    block: Vec<u8>,
    block_pos: usize,
    /// A complete stream has been decoded: what follows may be padding.
    any: bool,
}

#[cfg(feature = "lz4")]
impl<R: Read> Lz4Reader<R> {
    fn new(r: R) -> Self {
        Self {
            src: engine::Source::new(r),
            pump: engine::Pump::new(),
            state: Lz4State::Start,
            block: Vec::new(),
            block_pos: 0,
            any: false,
        }
    }
}

#[cfg(feature = "lz4")]
fn le32(b: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
}

#[cfg(feature = "lz4")]
impl<R: Read> Read for Lz4Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        use compcol::Algorithm;
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(rest) = self.block.get(self.block_pos..)
                && !rest.is_empty()
            {
                let n = rest.len().min(out.len());
                out[..n].copy_from_slice(&rest[..n]);
                self.block_pos += n;
                return Ok(n);
            }
            match &mut self.state {
                Lz4State::Done => return Ok(0),
                Lz4State::Start => {
                    let magic = le32(self.src.fill(4)?);
                    match magic {
                        Some(LZ4_LEGACY_MAGIC) => {
                            self.src.consume(4);
                            self.state = Lz4State::Legacy { blocks: false };
                        }
                        Some(m) if lz4_is_magic(m) => {
                            self.pump.restart();
                            self.state =
                                Lz4State::Frame(Box::new(compcol::lz4::frame::LZ4Frame::decoder()));
                        }
                        // Padding or foreign data after a complete stream.
                        _ if self.any => self.state = Lz4State::Done,
                        _ => return Err(engine::bad("lz4: not an LZ4 stream".into())),
                    }
                }
                Lz4State::Frame(dec) => {
                    let (n, end) = self.pump.run(dec.as_mut(), &mut self.src, out, "lz4")?;
                    if end {
                        self.any = true;
                        self.state = Lz4State::Start;
                    }
                    if n > 0 {
                        return Ok(n);
                    }
                }
                Lz4State::Legacy { blocks } => {
                    let head = self.src.fill(4)?;
                    if head.is_empty() {
                        self.any = true;
                        self.state = Lz4State::Done;
                        continue;
                    }
                    let Some(size) = le32(head) else {
                        return Err(engine::truncated("lz4 legacy"));
                    };
                    let size = size as usize;
                    if size > LZ4_LEGACY_BOUND {
                        // Not a block: the next stream's magic, or junk.
                        if !*blocks && !lz4_is_magic(size as u32) {
                            return Err(engine::bad(format!(
                                "lz4 legacy: block size {size} out of range"
                            )));
                        }
                        self.any = true;
                        self.state = Lz4State::Start;
                        continue;
                    }
                    self.src.consume(4);
                    let data = self.src.fill(size)?;
                    let Some(data) = data.get(..size) else {
                        return Err(engine::truncated("lz4 legacy"));
                    };
                    compcol::lz4::block::decode_block(data, &mut self.block, LZ4_LEGACY_BLOCK)
                        .map_err(|e| engine::bad(format!("lz4 legacy: {e}")))?;
                    self.block_pos = 0;
                    self.src.consume(size);
                    *blocks = true;
                }
            }
        }
    }
}

// ============================== lzip ==============================

/// Largest dictionary an lzip header can declare (512 MiB).
#[cfg(feature = "lzip")]
const LZIP_MAX_DICT: u32 = 1 << 29;
/// Most bytes compcol's LZMA decoder can have taken past the end marker
/// (its lookahead gate is 20 bytes); see `LzipReader::close_member`.
#[cfg(feature = "lzip")]
const MAX_HELD: usize = 32;
#[cfg(feature = "lzip")]
use super::lzip_dict_size;

#[cfg(feature = "lzip")]
struct LzipMember {
    dec: compcol::lzma::Decoder,
    version: u8,
    /// [`engine::Source::taken`] at the member's first header byte.
    start: u64,
    crc: u32,
    data_len: u64,
}

/// A multi-member lzip file: per member a 6-byte header (`LZIP`, version
/// 0 or 1, coded dictionary size), an LZMA stream with fixed properties
/// (lc=3, lp=0, pb=2) closed by an end marker, and a trailer — CRC-32 and
/// size of the data, plus the member's own size in version 1.
#[cfg(feature = "lzip")]
struct LzipReader<R> {
    src: engine::Source<R>,
    pump: engine::Pump,
    member: Option<Box<LzipMember>>,
    members: u64,
    done: bool,
}

#[cfg(feature = "lzip")]
impl<R: Read> LzipReader<R> {
    fn new(r: R) -> Self {
        Self {
            src: engine::Source::new(r),
            pump: engine::Pump::new(),
            member: None,
            members: 0,
            done: false,
        }
    }

    /// Read a member header; `None` at the end of the file.
    fn open_member(&mut self) -> std::io::Result<Option<Box<LzipMember>>> {
        use compcol::Decoder;
        let start = self.src.taken();
        let head = self.src.fill(6)?;
        let (version, coded) = match head.get(..6) {
            Some([b'L', b'Z', b'I', b'P', version, coded]) => (*version, *coded),
            // Trailing data after the last member is ignored, as lzip does.
            _ if self.members > 0 => return Ok(None),
            _ => return Err(engine::bad("lzip: not an lzip stream".into())),
        };
        if version > 1 {
            return Err(engine::bad(format!(
                "lzip: unsupported member version {version}"
            )));
        }
        let dict = lzip_dict_size(coded).ok_or_else(|| {
            engine::bad(format!("lzip: invalid dictionary size code {coded:#04x}"))
        })?;
        self.src.consume(6);
        // An lzip member body is exactly an `.lzma` stream of unknown
        // size without its 13-byte header: hand compcol that header.
        let mut header = [0xFFu8; 13];
        header[0] = 0x5D;
        header[1..5].copy_from_slice(&dict.to_le_bytes());
        let mut dec = compcol::lzma::Decoder::with_config(
            compcol::lzma::DecoderConfig::with_max_dict_size(u64::from(LZIP_MAX_DICT)),
        );
        let mut fed = 0;
        while let Some(rest) = header.get(fed..)
            && !rest.is_empty()
        {
            let (p, _) = dec
                .decode(rest, &mut [])
                .map_err(|e| engine::bad(format!("lzip: {e}")))?;
            if p.consumed == 0 {
                return Err(engine::bad("lzip: decoder refused the header".into()));
            }
            fed += p.consumed;
        }
        self.pump.restart();
        Ok(Some(Box::new(LzipMember {
            dec,
            version,
            start,
            crc: 0,
            data_len: 0,
        })))
    }

    /// Check the trailer that follows a member's end marker.
    fn close_member(&mut self, m: &LzipMember) -> std::io::Result<()> {
        let len = if m.version == 0 { 12 } else { 20 };
        // compcol's LZMA decoder holds back the last bytes of each input
        // slice until 20 more follow, and on reaching the end marker can
        // return only bytes of the *current* call: when the marker fell
        // inside held-back bytes (an input chunk or the file ending just
        // past it), up to 19 bytes after the marker — the start of this
        // trailer — count as consumed. So look for the trailer at the
        // read position and at each of the few places just behind it; it
        // is recognised by its CRC-32, data size and (v1) member size all
        // matching what was decoded.
        self.src.fill(len)?;
        let body_end = self.src.taken();
        let max_back = usize::try_from(body_end.saturating_sub(m.start + 6))
            .unwrap_or(usize::MAX)
            .min(MAX_HELD);
        let mut complete = false;
        for back in 0..=max_back {
            let Some(t) = self.src.window(back, len) else {
                continue;
            };
            complete = true;
            let u32_at = |o: usize| t.get(o..o + 4).and_then(|b| b.try_into().ok());
            let u64_at = |o: usize| t.get(o..o + 8).and_then(|b| b.try_into().ok());
            let member_len = body_end - back as u64 - m.start + len as u64;
            if u32_at(0).map(u32::from_le_bytes) == Some(m.crc)
                && u64_at(4).map(u64::from_le_bytes) == Some(m.data_len)
                && (m.version == 0 || u64_at(12).map(u64::from_le_bytes) == Some(member_len))
            {
                self.src.rewind(back);
                self.src.consume(len);
                self.members += 1;
                return Ok(());
            }
        }
        Err(if complete {
            engine::bad("lzip: member trailer mismatch (CRC-32 or sizes)".into())
        } else {
            engine::truncated("lzip")
        })
    }
}

#[cfg(feature = "lzip")]
impl<R: Read> Read for LzipReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.done {
                return Ok(0);
            }
            let Some(mut m) = self.member.take() else {
                match self.open_member()? {
                    Some(m) => self.member = Some(m),
                    None => self.done = true,
                }
                continue;
            };
            let (n, end) = self.pump.run(&mut m.dec, &mut self.src, out, "lzip")?;
            if let Some(data) = out.get(..n) {
                m.crc = crate::crc::crc32_append(m.crc, data);
                m.data_len += n as u64;
            }
            if end {
                self.close_member(&m)?;
            } else {
                self.member = Some(m);
            }
            if n > 0 {
                return Ok(n);
            }
        }
    }
}
