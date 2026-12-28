//! WOF file-provider stream decoding for Windows system-compressed files.
//!
//! The named `$DATA` stream has a table of relative chunk offsets followed by
//! independent XPRESS-Huffman 4/8/16 KiB or WIM-profile LZX chunks. WIM-backed
//! WOF files require a separate backing image and are not handled here.

use crate::Error;

const WOF_TAG: u32 = 0x8000_0017;
const WOF_PROVIDER_FILE: u32 = 2;
const WOF_VERSION: u32 = 1;
const MAX_CHUNK: usize = 1 << 15;

/// Whether the value is an NTFS WOF reparse point.
pub(super) fn is_wof_reparse(value: &[u8]) -> bool {
    value.get(..4).is_some_and(|b| b == WOF_TAG.to_le_bytes())
}

/// Decode an NTFS WOF file-provider reparse point and its `WofCompressedData`
/// stream into the declared unnamed-stream size.
pub(super) fn decode(
    reparse: &[u8],
    compressed: &[u8],
    expected_size: u64,
    max_size: u64,
) -> crate::Result<Vec<u8>> {
    if reparse.len() < 24 {
        return Err(invalid("short WOF reparse point"));
    }
    let data_len = usize::from(u16::from_le_bytes([reparse[4], reparse[5]]));
    let reparse_end = 8usize
        .checked_add(data_len)
        .ok_or_else(|| invalid("WOF reparse length overflow"))?;
    if !is_wof_reparse(reparse) || reparse_end > reparse.len() || data_len < 16 {
        return Err(invalid("invalid WOF reparse point"));
    }
    if le32(reparse, 8)? != WOF_VERSION || le32(reparse, 12)? != WOF_PROVIDER_FILE {
        return Err(Error::Unsupported(
            "ntfs: WOF provider is not the file provider".into(),
        ));
    }
    if le32(reparse, 16)? != WOF_VERSION {
        return Err(Error::Unsupported(
            "ntfs: unsupported WOF file-provider version".into(),
        ));
    }
    let algorithm = le32(reparse, 20)?;
    let chunk_size = match algorithm {
        0 => 1usize << 12,
        1 => 1usize << 15,
        2 => 1usize << 13,
        3 => 1usize << 14,
        _ => {
            return Err(Error::Unsupported(format!(
                "ntfs: unknown WOF compression format {algorithm}"
            )));
        }
    };
    if expected_size > max_size {
        return Err(invalid("WOF declared size exceeds volume size"));
    }
    let output_len = usize::try_from(expected_size)
        .map_err(|_| invalid("WOF output size does not fit in memory"))?;
    if output_len == 0 {
        return if compressed.is_empty() {
            Ok(Vec::new())
        } else {
            Err(invalid("nonempty WOF stream for empty file"))
        };
    }
    let chunks = output_len
        .checked_add(chunk_size - 1)
        .ok_or_else(|| invalid("WOF chunk count overflow"))?
        / chunk_size;
    let width = if expected_size < (1u64 << 32) {
        4usize
    } else {
        8usize
    };
    let table_size = chunks
        .saturating_sub(1)
        .checked_mul(width)
        .ok_or_else(|| invalid("WOF table size overflow"))?;
    if table_size > compressed.len() {
        return Err(invalid("truncated WOF chunk table"));
    }
    let payload_len = compressed.len() - table_size;
    let mut output = Vec::new();
    output
        .try_reserve_exact(output_len)
        .map_err(|_| invalid("cannot allocate WOF output"))?;
    for chunk_idx in 0..chunks {
        let plain_start = chunk_idx * chunk_size;
        let plain_len = (output_len - plain_start).min(chunk_size);
        let start = if chunk_idx == 0 {
            0
        } else {
            read_offset(compressed, (chunk_idx - 1) * width, width)?
        };
        let end = if chunk_idx + 1 == chunks {
            payload_len
        } else {
            read_offset(compressed, chunk_idx * width, width)?
        };
        if end <= start || end > payload_len {
            return Err(invalid("invalid WOF chunk offsets"));
        }
        let stored = &compressed[table_size + start..table_size + end];
        if stored.len() > plain_len {
            return Err(invalid("WOF chunk is larger than its output"));
        }
        if stored.len() == plain_len {
            output.extend_from_slice(stored);
        } else {
            output.extend_from_slice(&decode_chunk(algorithm, stored, plain_len)?);
        }
    }
    if output.len() != output_len {
        return Err(invalid("WOF output length mismatch"));
    }
    Ok(output)
}

fn read_offset(data: &[u8], pos: usize, width: usize) -> crate::Result<usize> {
    let end = pos
        .checked_add(width)
        .ok_or_else(|| invalid("WOF offset overflow"))?;
    let bytes = data
        .get(pos..end)
        .ok_or_else(|| invalid("truncated WOF chunk offset"))?;
    let value = if width == 4 {
        u64::from(u32::from_le_bytes(
            bytes.try_into().map_err(|_| invalid("bad WOF offset"))?,
        ))
    } else {
        u64::from_le_bytes(bytes.try_into().map_err(|_| invalid("bad WOF offset"))?)
    };
    usize::try_from(value).map_err(|_| invalid("WOF chunk offset exceeds address space"))
}

fn decode_chunk(algorithm: u32, input: &[u8], output_len: usize) -> crate::Result<Vec<u8>> {
    if output_len > MAX_CHUNK {
        return Err(invalid("WOF chunk exceeds supported maximum"));
    }
    let mut output = vec![0; output_len];
    crate::fs::wim::decode_wof_chunk(algorithm == 1, input, &mut output)?;
    Ok(output)
}

fn le32(data: &[u8], pos: usize) -> crate::Result<u32> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| invalid("WOF field offset overflow"))?;
    let bytes = data
        .get(pos..end)
        .ok_or_else(|| invalid("truncated WOF reparse point"))?;
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| invalid("bad WOF u32"))?,
    ))
}

fn invalid(message: &str) -> Error {
    Error::InvalidImage(format!("ntfs: {message}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reparse(algorithm: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&WOF_TAG.to_le_bytes());
        bytes.extend_from_slice(&16u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&WOF_VERSION.to_le_bytes());
        bytes.extend_from_slice(&WOF_PROVIDER_FILE.to_le_bytes());
        bytes.extend_from_slice(&WOF_VERSION.to_le_bytes());
        bytes.extend_from_slice(&algorithm.to_le_bytes());
        bytes
    }

    #[test]
    fn uncompressed_wof_chunks_follow_offset_table() {
        let first = vec![0x41; 4096];
        let second = vec![0x42; 17];
        let mut stream = Vec::new();
        stream.extend_from_slice(&(first.len() as u32).to_le_bytes());
        stream.extend_from_slice(&first);
        stream.extend_from_slice(&second);
        let decoded = decode(
            &reparse(0),
            &stream,
            (first.len() + second.len()) as u64,
            1 << 20,
        )
        .unwrap();
        assert_eq!(&decoded[..first.len()], first.as_slice());
        assert_eq!(&decoded[first.len()..], second.as_slice());
    }

    #[test]
    fn rejects_bad_offsets_and_unknown_provider() {
        let mut stream = vec![0xff; 4];
        stream.extend_from_slice(&[0; 10]);
        assert!(decode(&reparse(0), &stream, 4097, 1 << 20).is_err());
        let mut rp = reparse(0);
        rp[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert!(decode(&rp, &[0; 4], 1, 1 << 20).is_err());
    }

    #[test]
    fn decodes_xpress_huffman_for_each_wof_block_size() {
        for (algorithm, size) in [(0, 4096), (2, 8192), (3, 16384)] {
            let plain = vec![b'X'; size];
            let framed =
                compcol::vec::compress_to_vec::<compcol::xpress_huffman::XpressHuffman>(&plain)
                    .unwrap();
            assert!(framed.len() > 4);
            let decoded =
                decode(&reparse(algorithm), &framed[4..], size as u64, size as u64).unwrap();
            assert_eq!(decoded, plain);
        }
    }

    #[test]
    fn decodes_lzx_with_wim_chunk_decoder() {
        // A small valid WIM-profile uncompressed block (the actual WIM
        // decoder vector is hand-built because wimlib does not emit type 3).
        let data = b"hello";
        let bits = (0b011u32 << 29) | ((data.len() as u32) << 12);
        let mut stream = Vec::new();
        stream.extend_from_slice(&((bits >> 16) as u16).to_le_bytes());
        stream.extend_from_slice(&(bits as u16).to_le_bytes());
        for _ in 0..3 {
            stream.extend_from_slice(&1u32.to_le_bytes());
        }
        stream.extend_from_slice(data);
        stream.push(0);
        let mut output = [0u8; 5];
        crate::fs::wim::decode_wof_chunk(true, &stream, &mut output).unwrap();
        assert_eq!(&output, data);
    }
}
