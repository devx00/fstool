//! NTFS Encrypting File System (EFS) data-stream decryption.
//!
//! The caller supplies the already-unwrapped 256-bit File Encryption Key
//! (FEK). This module deliberately does not parse `$EFS` key wrappers or
//! perform certificate/private-key recovery.
//!
//! EFS AES-256 data is encrypted in independent 512-byte units using CBC with
//! a zero IV per unit. After CBC decryption, the first 16-byte block is XORed
//! with the EFS unit mask. The two mask words are little-endian
//! `0x5816657be9161312 + byte_offset` and
//! `0x1989adbe44918961 + byte_offset`, where `byte_offset` is the absolute
//! stream byte offset of the 512-byte unit. This layout is documented by the
//! ntfs-3g `ntfsdecrypt` implementation (`ntfs_fek_decrypt_sector`); the
//! implementation here uses purecrypto's independent AES primitive.

use purecrypto::cipher::{Aes256, BlockCipher};

use crate::{Error, Result};

const EFS_UNIT_SIZE: usize = 512;
const AES_BLOCK_SIZE: usize = 16;
const EFS_AES_MASK_0: u64 = 0x5816_657b_e916_1312;
const EFS_AES_MASK_1: u64 = 0x1989_adbe_4491_8961;

/// Decrypt EFS AES-256 ciphertext in place using an already-unwrapped FEK.
///
/// `stream_offset` is the absolute byte offset of `data` in the NTFS stream
/// and must identify a 512-byte EFS-unit boundary. The buffer must consist of
/// whole AES blocks; its final EFS unit may be shorter than 512 bytes (for a
/// padded/truncated stream tail), but must still be AES-block aligned. The
/// caller is responsible for trimming any EFS padding to the file's logical
/// size after decryption.
///
/// This function supports the AES-256 FEK algorithm only. Unsupported EFS
/// algorithms (including legacy DES-family FEKs) are intentionally not
/// guessed or reinterpreted as AES keys.
pub fn decrypt_data(data: &mut [u8], fek: &[u8; 32], stream_offset: u64) -> Result<()> {
    if !stream_offset.is_multiple_of(EFS_UNIT_SIZE as u64) {
        return Err(Error::InvalidArgument(
            "ntfs efs: stream offset must be 512-byte aligned".into(),
        ));
    }
    if !data.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(Error::InvalidArgument(
            "ntfs efs: ciphertext length must be AES-block aligned".into(),
        ));
    }

    let unit_count = data.len().div_ceil(EFS_UNIT_SIZE);
    if let Some(last_unit_index) = unit_count.checked_sub(1) {
        let last_delta = (last_unit_index as u64)
            .checked_mul(EFS_UNIT_SIZE as u64)
            .ok_or_else(|| Error::InvalidArgument("ntfs efs: stream offset overflow".into()))?;
        let last_offset = stream_offset
            .checked_add(last_delta)
            .ok_or_else(|| Error::InvalidArgument("ntfs efs: stream offset overflow".into()))?;
        EFS_AES_MASK_0
            .checked_add(last_offset)
            .and_then(|_| EFS_AES_MASK_1.checked_add(last_offset))
            .ok_or_else(|| Error::InvalidArgument("ntfs efs: AES mask offset overflow".into()))?;
    }

    let cipher = Aes256::new(fek);
    for (unit_index, unit) in data.chunks_mut(EFS_UNIT_SIZE).enumerate() {
        let unit_delta = (unit_index as u64)
            .checked_mul(EFS_UNIT_SIZE as u64)
            .ok_or_else(|| Error::InvalidArgument("ntfs efs: stream offset overflow".into()))?;
        let unit_offset = stream_offset
            .checked_add(unit_delta)
            .ok_or_else(|| Error::InvalidArgument("ntfs efs: stream offset overflow".into()))?;
        let mask_0 = EFS_AES_MASK_0
            .checked_add(unit_offset)
            .ok_or_else(|| Error::InvalidArgument("ntfs efs: AES mask offset overflow".into()))?;
        let mask_1 = EFS_AES_MASK_1
            .checked_add(unit_offset)
            .ok_or_else(|| Error::InvalidArgument("ntfs efs: AES mask offset overflow".into()))?;
        let mut mask = [0u8; AES_BLOCK_SIZE];
        mask[..8].copy_from_slice(&mask_0.to_le_bytes());
        mask[8..].copy_from_slice(&mask_1.to_le_bytes());

        // EFS uses CBC with a zero IV for each independent 512-byte unit,
        // then XORs the derived EFS IV into the first plaintext block.
        let mut previous_ciphertext = [0u8; AES_BLOCK_SIZE];
        for (block_index, block) in unit.chunks_exact_mut(AES_BLOCK_SIZE).enumerate() {
            let mut ciphertext = [0u8; AES_BLOCK_SIZE];
            ciphertext.copy_from_slice(block);
            let mut plaintext = ciphertext;
            cipher.decrypt_block(&mut plaintext);
            for (byte, previous) in plaintext.iter_mut().zip(previous_ciphertext) {
                *byte ^= previous;
            }
            if block_index == 0 {
                for (byte, mask_byte) in plaintext.iter_mut().zip(mask) {
                    *byte ^= mask_byte;
                }
            }
            block.copy_from_slice(&plaintext);
            previous_ciphertext = ciphertext;
        }
    }
    Ok(())
}
