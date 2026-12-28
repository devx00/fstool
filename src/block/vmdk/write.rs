//! Writer for standalone monolithicSparse images with 64 KiB grains and
//! redundant grain tables, used by [`crate::block::imageops::convert_image`].

use crate::block::{BlockDevice, LockedFile, file::pwrite_all};
use crate::{Error, Result};
use std::path::Path;

const SECTOR: u64 = 512;
const GRAIN_SECTORS: u64 = 128;
const ENTRIES: u64 = 512;
const DESCRIPTOR_SECTORS: u64 = 20;
const REDUNDANT: u32 = 2;

fn invalid() -> Error {
    Error::InvalidImage("VMDK: descriptor does not fit its reserved sectors".into())
}

pub(in crate::block) fn write(src: &mut dyn BlockDevice, path: &Path, output: &Path) -> Result<()> {
    let size = src.total_size();
    if size == 0 || !size.is_multiple_of(SECTOR) || size > 1 << 41 {
        return Err(Error::InvalidArgument(
            "VMDK: expected a nonempty multiple of 512 bytes up to 2 TiB".into(),
        ));
    }
    let name = output
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.chars().any(|c| c.is_control() || matches!(c, '"' | '\\')))
        .ok_or_else(|| {
            Error::InvalidArgument(
                "VMDK: output needs a UTF-8 name without control characters, quotes or backslashes"
                    .into(),
            )
        })?;
    let sectors = size / SECTOR;
    let tables = sectors.div_ceil(GRAIN_SECTORS * ENTRIES);
    let dir_size = (tables * 4).div_ceil(SECTOR);
    let table_size = ENTRIES * 4 / SECTOR;
    let redundant = 1 + DESCRIPTOR_SECTORS;
    let directory = redundant + dir_size + table_size * tables;
    let overhead = (directory + dir_size + table_size * tables).next_multiple_of(GRAIN_SECTORS);
    let mut h = [0u8; 512];
    h[..4].copy_from_slice(b"KDMV");
    h[4..8].copy_from_slice(&1u32.to_le_bytes());
    h[8..12].copy_from_slice(&(1 | REDUNDANT).to_le_bytes());
    h[12..20].copy_from_slice(&sectors.to_le_bytes());
    h[20..28].copy_from_slice(&GRAIN_SECTORS.to_le_bytes());
    h[28..36].copy_from_slice(&1u64.to_le_bytes());
    h[36..44].copy_from_slice(&DESCRIPTOR_SECTORS.to_le_bytes());
    h[44..48].copy_from_slice(&(ENTRIES as u32).to_le_bytes());
    h[48..56].copy_from_slice(&redundant.to_le_bytes());
    h[56..64].copy_from_slice(&directory.to_le_bytes());
    h[64..72].copy_from_slice(&overhead.to_le_bytes());
    h[73..77].copy_from_slice(b"\n \r\n");
    let mut cid = [0; 4];
    crate::guid::fill_random(&mut cid);
    let cid = u32::from_le_bytes(cid).min(u32::MAX - 1);
    let cylinders = (sectors / (16 * 63)).max(1);
    let text = format!(
        "# Disk DescriptorFile\nversion=1\nCID={cid:08x}\nparentCID=ffffffff\ncreateType=\"monolithicSparse\"\n\nRW {sectors} SPARSE \"{name}\"\n\nddb.virtualHWVersion = \"4\"\nddb.geometry.cylinders = \"{cylinders}\"\nddb.geometry.heads = \"16\"\nddb.geometry.sectors = \"63\"\nddb.adapterType = \"ide\"\n"
    );
    if text.len() >= (DESCRIPTOR_SECTORS * SECTOR) as usize {
        return Err(invalid());
    }
    let file = LockedFile::create(path)?;
    file.set_len(overhead * SECTOR)?;
    pwrite_all(&file, &h, 0)?;
    pwrite_all(&file, text.as_bytes(), SECTOR)?;
    for dir in [redundant, directory] {
        let mut gd = vec![0; tables as usize * 4];
        for (index, entry) in gd.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *entry = ((dir + dir_size + index as u64 * table_size) as u32).to_le_bytes();
        }
        pwrite_all(&file, &gd, dir * SECTOR)?;
    }
    let mut buf = vec![0; (GRAIN_SECTORS * SECTOR) as usize];
    let mut guest = 0;
    let mut next = overhead;
    for i in 0..tables {
        let mut table = [0u8; ENTRIES as usize * 4];
        for gte in table.as_chunks_mut::<4>().0 {
            if guest == size {
                break;
            }
            let n = (size - guest).min(buf.len() as u64) as usize;
            src.read_at(guest, &mut buf[..n])?;
            if buf[..n].iter().any(|&b| b != 0) {
                *gte = u32::try_from(next)
                    .map_err(|_| {
                        Error::Unsupported("VMDK: host extent exceeds 32-bit grain offsets".into())
                    })?
                    .to_le_bytes();
                buf[n..].fill(0);
                pwrite_all(&file, &buf, next * SECTOR)?;
                next += GRAIN_SECTORS;
            }
            guest += n as u64;
        }
        for dir in [redundant, directory] {
            pwrite_all(&file, &table, (dir + dir_size + i * table_size) * SECTOR)?;
        }
    }
    file.sync_all()?;
    Ok(())
}
