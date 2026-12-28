//! F2FS extended attributes.
//!
//! An inode's xattrs are one byte stream: the inline xattr area at the
//! tail of the inode's `i_addr` (when `F2FS_INLINE_XATTR` is set)
//! followed by the payload of the xattr node `i_xattr_nid` (a node block
//! minus its footer). The stream opens with a 24-byte
//! `f2fs_xattr_header`; entries follow, each
//!
//! ```text
//! u8  e_name_index    namespace
//! u8  e_name_len
//! u16 e_value_size
//! ..  name, then value, padded to a multiple of 4
//! ```
//!
//! and the list ends at an entry whose first four bytes are zero.
//!
//! POSIX ACLs are stored in f2fs's compact form and converted here to
//! the `posix_acl_xattr` layout `getxattr(2)` returns, so values match
//! what a mounted volume shows.
//!
//! Reference: kernel `fs/f2fs/xattr.{c,h}`, `fs/f2fs/acl.{c,h}`.

use crate::Result;

/// `sizeof(struct f2fs_xattr_header)`.
const XATTR_HEADER_SIZE: usize = 24;

pub(crate) const INDEX_USER: u8 = 1;
pub(crate) const INDEX_POSIX_ACL_ACCESS: u8 = 2;
pub(crate) const INDEX_POSIX_ACL_DEFAULT: u8 = 3;
pub(crate) const INDEX_TRUSTED: u8 = 4;
pub(crate) const INDEX_SECURITY: u8 = 6;
pub(crate) const INDEX_ADVISE: u8 = 7;
/// fscrypt context, name `"c"`. (Index 11, name `"v"`, is the fs-verity
/// descriptor; like this one it has no user-visible name.)
pub(crate) const INDEX_ENCRYPTION: u8 = 9;

/// One on-disk xattr entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawXattr {
    pub index: u8,
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

/// Walk the entries of an xattr stream (`inline` area then xattr-node
/// payload, already concatenated).
pub(crate) fn parse(stream: &[u8]) -> Result<Vec<RawXattr>> {
    let mut out = Vec::new();
    let mut off = XATTR_HEADER_SIZE;
    // Each entry takes at least 4 bytes, so the loop is bounded by the
    // stream length.
    while let Some(head) = stream.get(off..off + 4) {
        if head == [0, 0, 0, 0] {
            break;
        }
        let name_len = head[1] as usize;
        let value_size = u16::from_le_bytes([head[2], head[3]]) as usize;
        let name_start = off + 4;
        let value_start = name_start + name_len;
        let end = value_start + value_size;
        let (Some(name), Some(value)) = (
            stream.get(name_start..value_start),
            stream.get(value_start..end),
        ) else {
            return Err(crate::Error::InvalidImage(
                "f2fs: xattr entry runs past the xattr area".into(),
            ));
        };
        out.push(RawXattr {
            index: head[0],
            name: name.to_vec(),
            value: value.to_vec(),
        });
        off = (end + 3) & !3;
    }
    Ok(out)
}

/// The name `listxattr(2)` shows for an entry, `None` for the internal
/// ones the kernel hides (encryption context, verity descriptor) and
/// for namespaces it has no handler for.
pub(crate) fn user_visible_name(x: &RawXattr) -> Option<String> {
    let suffix = String::from_utf8_lossy(&x.name);
    Some(match x.index {
        INDEX_USER => format!("user.{suffix}"),
        INDEX_POSIX_ACL_ACCESS => "system.posix_acl_access".to_string(),
        INDEX_POSIX_ACL_DEFAULT => "system.posix_acl_default".to_string(),
        INDEX_TRUSTED => format!("trusted.{suffix}"),
        INDEX_SECURITY => format!("security.{suffix}"),
        INDEX_ADVISE => "system.advise".to_string(),
        _ => return None,
    })
}

/// The value `getxattr(2)` returns for an entry: ACLs converted from
/// f2fs's on-disk form, everything else verbatim.
pub(crate) fn user_visible_value(x: &RawXattr) -> Vec<u8> {
    match x.index {
        INDEX_POSIX_ACL_ACCESS | INDEX_POSIX_ACL_DEFAULT => {
            acl_to_posix(&x.value).unwrap_or_else(|| x.value.clone())
        }
        _ => x.value.clone(),
    }
}

const ACL_USER: u16 = 0x02;
const ACL_GROUP: u16 = 0x08;
const ACL_UNDEFINED_ID: u32 = u32::MAX;

/// Convert an on-disk f2fs ACL (`f2fs_acl_header` version 1, then
/// entries of `{tag, perm}` with an `id` only for `ACL_USER` /
/// `ACL_GROUP`) to the `posix_acl_xattr` layout (version 2, uniform
/// `{tag, perm, id}` entries). `None` when the value is not a
/// well-formed f2fs ACL.
fn acl_to_posix(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.get(..4)? != 1u32.to_le_bytes() {
        return None;
    }
    let mut out = Vec::with_capacity(4 + raw.len() * 2);
    out.extend_from_slice(&2u32.to_le_bytes());
    let mut off = 4;
    while off < raw.len() {
        let head = raw.get(off..off + 4)?;
        let tag = u16::from_le_bytes([head[0], head[1]]);
        out.extend_from_slice(head);
        off += 4;
        if tag == ACL_USER || tag == ACL_GROUP {
            out.extend_from_slice(raw.get(off..off + 4)?);
            off += 4;
        } else {
            out.extend_from_slice(&ACL_UNDEFINED_ID.to_le_bytes());
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(index: u8, name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut e = vec![index, name.len() as u8];
        e.extend_from_slice(&(value.len() as u16).to_le_bytes());
        e.extend_from_slice(name);
        e.extend_from_slice(value);
        e.resize(e.len().next_multiple_of(4), 0);
        e
    }

    #[test]
    fn walks_entries_and_stops_at_terminator() {
        let mut s = vec![0u8; XATTR_HEADER_SIZE];
        s.extend(entry(INDEX_USER, b"k", b"value"));
        s.extend(entry(INDEX_ENCRYPTION, b"c", &[2; 40]));
        s.extend([0u8; 8]);
        s.extend(entry(INDEX_USER, b"after-terminator", b"x"));
        let got = parse(&s).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(user_visible_name(&got[0]).as_deref(), Some("user.k"));
        assert_eq!(got[0].value, b"value");
        assert_eq!(user_visible_name(&got[1]), None);
        assert!(parse(&[]).unwrap().is_empty());
    }

    #[test]
    fn rejects_entry_past_the_area() {
        let mut s = vec![0u8; XATTR_HEADER_SIZE];
        s.extend([INDEX_USER, 3, 0xFF, 0x7F, b'a', b'b', b'c', 0]);
        assert!(parse(&s).is_err());
    }

    #[test]
    fn acl_converts_to_posix_layout() {
        // user::rw-, user:1000:r--, group::r--, mask::r--, other::---
        let mut raw = 1u32.to_le_bytes().to_vec();
        raw.extend([0x01, 0, 6, 0]);
        raw.extend([0x02, 0, 4, 0]);
        raw.extend(1000u32.to_le_bytes());
        raw.extend([0x04, 0, 4, 0]);
        raw.extend([0x10, 0, 4, 0]);
        raw.extend([0x20, 0, 0, 0]);
        let got = acl_to_posix(&raw).unwrap();
        assert_eq!(got.len(), 4 + 5 * 8);
        assert_eq!(got[..4], 2u32.to_le_bytes());
        assert_eq!(got[4..12], [0x01, 0, 6, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(got[12..16], [0x02, 0, 4, 0]);
        assert_eq!(got[16..20], 1000u32.to_le_bytes());
        assert!(acl_to_posix(&raw[..raw.len() - 2]).is_none());
        assert!(acl_to_posix(&[9, 0, 0, 0]).is_none());
    }
}
