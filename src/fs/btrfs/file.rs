//! Seekable, sparse-aware Btrfs data reader with zlib, LZO and zstd
//! extent decompression.

use super::tree::Key;
use super::{Btrfs, EXTENT_DATA, Inode, invalid, le32, le64, unsupported};
use crate::compression::{Algo, decompress};
use crate::{Result, block::BlockDevice, fs::FileReadHandle};
use std::io::{self, Read, Seek, SeekFrom};

/// Upper bound on one compressed extent, stored or decoded. The kernel
/// never writes more than 128 KiB either way.
const MAX_ENCODED: u64 = 1 << 20;

#[derive(Clone, Copy)]
enum Codec {
    Zlib,
    Lzo,
    Zstd,
}

enum Body {
    /// Zeros: a hole, a preallocated range or the tail past an extent.
    Hole,
    /// Plain bytes stored in the tree leaf.
    Inline(Vec<u8>),
    /// Plain bytes at a logical address.
    Disk(u64),
    /// Encoded bytes in the tree leaf, decoding to `ram` bytes.
    InlineEncoded {
        codec: Codec,
        data: Vec<u8>,
        ram: u64,
    },
    /// An encoded extent of `stored` bytes at `addr` decoding to `ram`
    /// bytes, of which this range starts `skip` bytes in.
    DiskEncoded {
        codec: Codec,
        addr: u64,
        stored: u64,
        ram: u64,
        skip: u64,
    },
}

/// One contiguous range of the file and where its bytes come from.
struct Extent {
    start: u64,
    end: u64,
    body: Body,
}

/// A borrowed volume and device. Extents are located and file bytes
/// fetched on demand, so nothing scales with the file's size.
pub struct FileReader<'a> {
    fs: &'a Btrfs,
    dev: &'a mut dyn BlockDevice,
    inode: Inode,
    pos: u64,
    current: Option<Extent>,
    /// The decoded bytes of `current`, when it is an encoded extent.
    decoded: Option<Vec<u8>>,
}

impl<'a> FileReader<'a> {
    pub(super) fn open(fs: &'a Btrfs, dev: &'a mut dyn BlockDevice, inode: Inode) -> Self {
        Self {
            fs,
            dev,
            inode,
            pos: 0,
            current: None,
            decoded: None,
        }
    }

    /// Find the extent or gap containing `pos`, which is below the size.
    fn locate(&mut self, pos: u64) -> Result<Extent> {
        let fs = self.fs;
        let (trees, root, id) = (&fs.trees, self.inode.tree.root, self.inode.id);
        let lo = Key(id, EXTENT_DATA, 0);
        if let Some((key, item)) = trees.last(self.dev, root, lo, Key(id, EXTENT_DATA, pos))? {
            let extent = decode(key.2, &item)?;
            if pos < extent.end {
                return Ok(extent);
            }
        }
        // A gap: zeros up to the next extent or the end of the file.
        let mut end = self.inode.attrs.size;
        let hi = Key(id, EXTENT_DATA, u64::MAX);
        trees.walk(
            self.dev,
            root,
            Key(id, EXTENT_DATA, pos),
            hi,
            &mut |key, _| {
                end = end.min(key.2);
                Ok(false)
            },
        )?;
        Ok(Extent {
            start: pos,
            end,
            body: Body::Hole,
        })
    }

    fn fill(&mut self, buf: &mut [u8]) -> Result<usize> {
        let size = self.inode.attrs.size;
        if buf.is_empty() || self.pos >= size {
            return Ok(0);
        }
        if !self
            .current
            .as_ref()
            .is_some_and(|e| (e.start..e.end).contains(&self.pos))
        {
            self.current = Some(self.locate(self.pos)?);
            self.decoded = None;
        }
        let Some(extent) = &self.current else {
            return Err(invalid("no extent at file offset"));
        };
        let n = (extent.end.min(size) - self.pos).min(buf.len() as u64) as usize;
        let buf = &mut buf[..n];
        let off = self.pos - extent.start;
        match &extent.body {
            Body::Hole => buf.fill(0),
            Body::Inline(bytes) => copy(bytes, off, buf),
            Body::Disk(addr) => {
                let addr = addr
                    .checked_add(off)
                    .ok_or_else(|| invalid("extent address overflow"))?;
                if !self.inode.nodatasum {
                    self.fs
                        .trees
                        .read_checked_data(self.dev, self.fs.csum_root, addr, buf)?;
                } else {
                    self.fs.trees.read_data(self.dev, addr, buf)?;
                }
            }
            Body::InlineEncoded { codec, data, ram } => {
                if self.decoded.is_none() {
                    self.decoded = Some(decode_extent(*codec, data, *ram, self.fs.sector_size())?);
                }
                copy(self.decoded.as_deref().unwrap_or_default(), off, buf);
            }
            Body::DiskEncoded {
                codec,
                addr,
                stored,
                ram,
                skip,
            } => {
                if self.decoded.is_none() {
                    let mut data = vec![0; *stored as usize];
                    if self.inode.nodatasum {
                        self.fs.trees.read_data(self.dev, *addr, &mut data)?;
                    } else {
                        self.fs.trees.read_checked_data(
                            self.dev,
                            self.fs.csum_root,
                            *addr,
                            &mut data,
                        )?;
                    }
                    self.decoded = Some(decode_extent(*codec, &data, *ram, self.fs.sector_size())?);
                }
                copy(self.decoded.as_deref().unwrap_or_default(), skip + off, buf);
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// Copy `src[off..]` into `out`, zero-filling whatever `src` lacks.
fn copy(src: &[u8], off: u64, out: &mut [u8]) {
    let src = usize::try_from(off)
        .ok()
        .and_then(|off| src.get(off..))
        .unwrap_or_default();
    let n = src.len().min(out.len());
    out[..n].copy_from_slice(&src[..n]);
    out[n..].fill(0);
}

/// Decode a file extent item stored at file offset `start`.
fn decode(start: u64, b: &[u8]) -> Result<Extent> {
    if b.len() < 21 {
        return Err(invalid("short file extent"));
    }
    let ram = le64(b, 8);
    if b[17] != 0 || b[18..20] != [0; 2] {
        return Err(unsupported("encrypted or otherwise encoded file extent"));
    }
    let codec = match b[16] {
        0 => None,
        1 => Some(Codec::Zlib),
        2 => Some(Codec::Lzo),
        3 => Some(Codec::Zstd),
        _ => return Err(unsupported("unknown extent compression")),
    };
    if codec.is_some() && ram > MAX_ENCODED {
        return Err(unsupported("compressed extent larger than 1 MiB"));
    }
    let (len, body) = match b[20] {
        0 => {
            let data = b[21..].to_vec();
            match codec {
                None => (data.len() as u64, Body::Inline(data)),
                Some(codec) => (ram, Body::InlineEncoded { codec, data, ram }),
            }
        }
        1 | 2 if b.len() >= 53 => {
            let addr = le64(b, 21);
            let stored = le64(b, 29);
            let skip = le64(b, 37);
            let len = le64(b, 45);
            // A zero address is an explicit hole; preallocated space
            // reads as zeros until it is written.
            let body = match codec {
                _ if addr == 0 || b[20] == 2 => Body::Hole,
                None => {
                    if skip > stored || len > stored - skip {
                        return Err(invalid("data exceeds backing extent"));
                    }
                    Body::Disk(
                        addr.checked_add(skip)
                            .ok_or_else(|| invalid("extent address overflow"))?,
                    )
                }
                Some(codec) => {
                    if skip > ram || len > ram - skip {
                        return Err(invalid("data exceeds backing extent"));
                    }
                    if stored == 0 || stored > MAX_ENCODED {
                        return Err(unsupported("compressed extent larger than 1 MiB"));
                    }
                    Body::DiskEncoded {
                        codec,
                        addr,
                        stored,
                        ram,
                        skip,
                    }
                }
            };
            (len, body)
        }
        _ => return Err(invalid("invalid file extent type or size")),
    };
    let end = start
        .checked_add(len)
        .filter(|&end| end > start)
        .ok_or_else(|| invalid("empty or overflowing file extent"))?;
    Ok(Extent { start, end, body })
}

/// Decode one extent to at most `ram` bytes. A short result is
/// zero-extended by the caller.
fn decode_extent(codec: Codec, src: &[u8], ram: u64, sector: u32) -> Result<Vec<u8>> {
    let ram = ram as usize;
    let (algo, feature) = match codec {
        Codec::Zlib => (Algo::Zlib, "gzip"),
        Codec::Lzo => (Algo::Lzo, "lzo"),
        Codec::Zstd => (Algo::Zstd, "zstd"),
    };
    if !algo.enabled() {
        return Err(crate::Error::Unsupported(format!(
            "btrfs: {}-compressed extent; rebuild fstool with `--features {feature}`",
            algo.name()
        )));
    }
    match codec {
        Codec::Zlib => decompress(algo, src, ram),
        Codec::Zstd => decompress(algo, zstd_frame(src)?, ram),
        Codec::Lzo => lzo(src, ram, sector as usize),
    }
}

/// Btrfs LZO framing: a little-endian total length, then segments of
/// a length word and one LZO1X block that decodes to a sector or less.
/// A length word never straddles a sector boundary. The encoder pads
/// to the next sector instead.
fn lzo(src: &[u8], ram: usize, sector: usize) -> Result<Vec<u8>> {
    let bad = || invalid("malformed LZO extent");
    if src.len() < 4 {
        return Err(bad());
    }
    let total = (le32(src, 0) as usize).min(src.len());
    let mut out = Vec::with_capacity(ram);
    let mut pos = 4;
    while out.len() < ram && pos < total {
        let room = sector - pos % sector;
        if room < 4 {
            pos += room;
            continue;
        }
        let head = src.get(pos..pos + 4).ok_or_else(bad)?;
        let len = le32(head, 0) as usize;
        pos += 4;
        let end = pos.checked_add(len).filter(|&end| len != 0 && end <= total);
        let segment = src.get(pos..end.ok_or_else(bad)?).ok_or_else(bad)?;
        let piece = decompress(Algo::Lzo, segment, sector.min(ram - out.len()))?;
        out.extend_from_slice(&piece);
        pos += len;
    }
    Ok(out)
}

/// The first zstd frame in `src`. The stored extent is padded to a
/// sector boundary, and the padding is not part of the frame.
fn zstd_frame(src: &[u8]) -> Result<&[u8]> {
    let bad = || invalid("malformed zstd extent");
    if src.len() < 6 || le32(src, 0) != 0xFD2F_B528 {
        return Err(bad());
    }
    let descriptor = src[4];
    let single_segment = descriptor & 0x20 != 0;
    let dictionary = [0, 1, 2, 4][usize::from(descriptor & 3)];
    let content = match descriptor >> 6 {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut pos = 5 + usize::from(!single_segment) + dictionary + content;
    loop {
        let head = src.get(pos..pos + 3).ok_or_else(bad)?;
        let head = u32::from(head[0]) | u32::from(head[1]) << 8 | u32::from(head[2]) << 16;
        let size = (head >> 3) as usize;
        // A run-length block stores one byte whatever its size.
        pos += 3 + if head >> 1 & 3 == 1 { 1 } else { size };
        if head & 1 != 0 {
            break;
        }
    }
    if descriptor & 4 != 0 {
        pos += 4;
    }
    src.get(..pos).ok_or_else(bad)
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.inode.attrs.size
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.fill(buf).map_err(io::Error::other)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(off) => i128::from(off),
            SeekFrom::Current(off) => i128::from(self.pos) + i128::from(off),
            SeekFrom::End(off) => i128::from(self.inode.attrs.size) + i128::from(off),
        };
        self.pos = u64::try_from(next).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "btrfs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(feature = "lzo", feature = "zstd"))]
    use crate::compression::compress;

    #[cfg(any(feature = "lzo", feature = "zstd"))]
    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// Frame segments as the kernel does, padding where a length word
    /// would straddle a sector. Returns the frame and the pad count.
    #[cfg(feature = "lzo")]
    fn frame(segments: &[&[u8]], sector: usize) -> (Vec<u8>, usize) {
        let mut out = vec![0; 4];
        let mut pads = 0;
        for plain in segments {
            let room = sector - out.len() % sector;
            if room < 4 {
                out.resize(out.len() + room, 0);
                pads += 1;
            }
            let packed = compress(Algo::Lzo, plain).unwrap();
            out.extend_from_slice(&(packed.len() as u32).to_le_bytes());
            out.extend_from_slice(&packed);
        }
        let total = out.len() as u32;
        out[..4].copy_from_slice(&total.to_le_bytes());
        (out, pads)
    }

    #[cfg(feature = "lzo")]
    #[test]
    fn lzo_length_word_never_straddles_a_sector() {
        let data = noise(3 * 4096);
        // Pick a first segment whose packed size leaves one to three
        // bytes in the sector, forcing the encoder to pad.
        let first = (3900..=4096)
            .find(|&len| frame(&[&data[..len], &data[len..len + 100]], 4096).1 == 1)
            .expect("some length leaves a short sector tail");
        let segments = [&data[..first], &data[4096..8192], &data[8192..]];
        let (packed, pads) = frame(&segments, 4096);
        assert!(pads >= 1);
        let plain: Vec<u8> = segments.concat();
        assert_eq!(lzo(&packed, plain.len(), 4096).unwrap(), plain);
        // The decoded size is capped by the extent's declared size.
        assert!(lzo(&packed, 100, 4096).is_err());
        // Sector padding after the frame is ignored, damage is not.
        let mut padded = packed.clone();
        padded.resize(packed.len().next_multiple_of(4096), 0);
        assert_eq!(lzo(&padded, plain.len(), 4096).unwrap(), plain);
        for cut in [0, 3, 7, 9, packed.len() / 2] {
            let _ = lzo(&packed[..cut], plain.len(), 4096);
        }
        let mut bad = packed;
        bad[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(lzo(&bad, plain.len(), 4096).is_err());
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_frame_ends_before_the_sector_padding() {
        let mut plain = noise(3000);
        plain.extend_from_slice(&[7; 150_000]);
        let packed = compress(Algo::Zstd, &plain).unwrap();
        let mut stored = packed.clone();
        stored.resize(packed.len().next_multiple_of(4096), 0);
        assert_eq!(zstd_frame(&stored).unwrap(), packed);
        assert_eq!(
            decode_extent(Codec::Zstd, &stored, plain.len() as u64, 4096).unwrap(),
            plain
        );
        for cut in 0..packed.len() {
            assert!(zstd_frame(&packed[..cut]).is_err());
        }
        assert!(zstd_frame(&[0; 64]).is_err());
    }

    #[test]
    fn extent_items_are_validated() {
        assert!(decode(0, &[0; 20]).is_err());
        // An empty inline extent and an unknown extent type.
        assert!(decode(0, &[0; 21]).is_err());
        let mut item = [0; 53];
        item[20] = 3;
        assert!(decode(0, &item).is_err());
        // A regular extent whose data lies outside its backing extent.
        item[20] = 1;
        item[21] = 1;
        item[29..37].copy_from_slice(&4096u64.to_le_bytes());
        item[37..45].copy_from_slice(&4000u64.to_le_bytes());
        item[45..53].copy_from_slice(&4096u64.to_le_bytes());
        assert!(decode(0, &item).is_err());
        item[37..45].fill(0);
        let extent = decode(8192, &item).unwrap();
        assert_eq!((extent.start, extent.end), (8192, 12288));
        assert!(decode(u64::MAX - 100, &item).is_err());
        // Encrypted, unknown codec, oversized compressed extent.
        for (at, value) in [(17, 1), (16, 9)] {
            let mut bad = item;
            bad[at] = value;
            assert!(decode(0, &bad).is_err());
        }
        item[16] = 1;
        item[8..16].copy_from_slice(&(MAX_ENCODED + 1).to_le_bytes());
        assert!(decode(0, &item).is_err());
    }
}
