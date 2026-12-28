//! The text descriptor: embedded in a hosted sparse extent or a file of
//! its own.

use crate::{Error, Result};

/// `parentCID` of an image without a parent.
pub(super) const NO_PARENT: u32 = 0xffff_ffff;
/// Largest descriptor read, embedded or standalone.
pub(super) const MAX_DESCRIPTOR: u64 = 1 << 20;
/// A 2 TiB disk split at 2 GiB has 1024 extents.
const MAX_EXTENTS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExtentType {
    /// `SPARSE`, `VMFSSPARSE`, `SESPARSE`: the file's magic decides.
    Sparse,
    /// `FLAT`, `VMFS`: raw sectors.
    Flat,
    /// `VMFSRDM`, `VMFSRAW`: a mapped host device.
    Device,
    Zero,
}

#[derive(Debug)]
pub(super) struct ExtentLine {
    /// `NOACCESS`: the range exists but its data may not be read.
    pub no_access: bool,
    pub sectors: u64,
    pub ty: ExtentType,
    pub name: String,
    /// First sector of a flat extent inside its file.
    pub offset: u64,
}

#[derive(Debug)]
pub(super) struct Descriptor {
    pub cid: u32,
    pub parent_cid: u32,
    pub create_type: String,
    pub parent_hint: Option<String>,
    pub extents: Vec<ExtentLine>,
}

impl Descriptor {
    /// Whether the disk maps a raw host device rather than image files.
    pub fn raw_device(&self) -> bool {
        matches!(
            self.create_type.as_str(),
            "fullDevice"
                | "partitionedDevice"
                | "vmfsRaw"
                | "vmfsRawDeviceMap"
                | "vmfsPassthroughRawDeviceMap"
        ) || self.extents.iter().any(|e| e.ty == ExtentType::Device)
    }
}

fn bad(what: &str) -> Error {
    Error::InvalidImage(format!("VMDK: descriptor: {what}"))
}

fn significant(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
}

fn key_value(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once('=')?;
    Some((key.trim(), value.trim().trim_matches('"')))
}

/// Cheap test of the first bytes of a file for a standalone descriptor.
pub(super) fn looks_like(head: &[u8]) -> bool {
    let head = head.split(|&b| b == 0).next().unwrap_or_default();
    let text = String::from_utf8_lossy(head);
    if text
        .get(..21)
        .is_some_and(|s| s.eq_ignore_ascii_case("# Disk DescriptorFile"))
    {
        return true;
    }
    let version = significant(&text)
        .next()
        .and_then(key_value)
        .is_some_and(|(k, v)| k.eq_ignore_ascii_case("version") && matches!(v, "1" | "2" | "3"));
    version && text.contains("createType")
}

fn extent(line: &str, access: &str) -> Result<ExtentLine> {
    let rest = line.get(access.len()..).unwrap_or_default().trim_start();
    let (sectors, rest) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    let sectors: u64 = sectors.parse().map_err(|_| bad("extent size"))?;
    let rest = rest.trim_start();
    let (ty, rest) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    let ty = match ty {
        "SPARSE" | "VMFSSPARSE" | "SESPARSE" => ExtentType::Sparse,
        "FLAT" | "VMFS" => ExtentType::Flat,
        "VMFSRDM" | "VMFSRAW" => ExtentType::Device,
        "ZERO" => ExtentType::Zero,
        other => {
            return Err(Error::Unsupported(format!(
                "VMDK: unknown extent type `{other}`"
            )));
        }
    };
    let rest = rest.trim();
    let (name, rest) = match rest.strip_prefix('"') {
        Some(quoted) => quoted
            .split_once('"')
            .ok_or_else(|| bad("unterminated extent file name"))?,
        None => rest.split_once(char::is_whitespace).unwrap_or((rest, "")),
    };
    let rest = rest.trim();
    let offset = if rest.is_empty() {
        0
    } else {
        rest.split_ascii_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| bad("extent offset"))?
    };
    if sectors == 0 || (name.is_empty() && ty != ExtentType::Zero) {
        return Err(bad("empty extent"));
    }
    Ok(ExtentLine {
        no_access: access == "NOACCESS",
        sectors,
        ty,
        name: name.to_string(),
        offset,
    })
}

pub(super) fn parse(raw: &[u8]) -> Result<Descriptor> {
    let raw = raw.split(|&b| b == 0).next().unwrap_or_default();
    let text = String::from_utf8_lossy(raw);
    let mut d = Descriptor {
        cid: NO_PARENT,
        parent_cid: NO_PARENT,
        create_type: String::new(),
        parent_hint: None,
        extents: Vec::new(),
    };
    let cid = |v: &str| u32::from_str_radix(v, 16).map_err(|_| bad("content ID"));
    for line in significant(&text) {
        let word = line.split_ascii_whitespace().next().unwrap_or_default();
        if matches!(word, "RW" | "RDONLY" | "NOACCESS") {
            if d.extents.len() == MAX_EXTENTS {
                return Err(bad("too many extents"));
            }
            d.extents.push(extent(line, word)?);
        } else if let Some((key, value)) = key_value(line) {
            match key {
                "version" if !matches!(value, "1" | "2" | "3") => {
                    return Err(Error::Unsupported(format!(
                        "VMDK: descriptor version {value}"
                    )));
                }
                "CID" => d.cid = cid(value)?,
                "parentCID" => d.parent_cid = cid(value)?,
                "createType" => d.create_type = value.to_string(),
                "parentFileNameHint" if !value.is_empty() => {
                    d.parent_hint = Some(value.to_string());
                }
                _ => {}
            }
        }
    }
    if d.extents.is_empty() {
        return Err(bad("no extents"));
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_extent_line_form() {
        let d = parse(
            b"# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=0000002a\n\
              createType=\"custom\"\nparentFileNameHint=\"base disk.vmdk\"\n\
              RW 16 SPARSE \"a b-s001.vmdk\"\nRDONLY 8 FLAT \"f.vmdk\" 24\n\
              NOACCESS 4 ZERO\nRW 2 VMFS \"v-flat.vmdk\"\nRW 2 VMFSSPARSE \"d-delta.vmdk\"\n\
              RW 2 SESPARSE \"d-sesparse.vmdk\"\nRW 2 VMFSRDM \"d-rdm.vmdk\"\n\
              RW 2 FLAT bare.img 7\nddb.adapterType = \"ide\"\n\0\0",
        )
        .unwrap();
        assert_eq!((d.cid, d.parent_cid), (0xffff_fffe, 42));
        assert_eq!(d.parent_hint.as_deref(), Some("base disk.vmdk"));
        let got: Vec<_> = d
            .extents
            .iter()
            .map(|e| (e.no_access, e.sectors, e.ty, e.name.as_str(), e.offset))
            .collect();
        assert_eq!(
            got,
            [
                (false, 16, ExtentType::Sparse, "a b-s001.vmdk", 0),
                (false, 8, ExtentType::Flat, "f.vmdk", 24),
                (true, 4, ExtentType::Zero, "", 0),
                (false, 2, ExtentType::Flat, "v-flat.vmdk", 0),
                (false, 2, ExtentType::Sparse, "d-delta.vmdk", 0),
                (false, 2, ExtentType::Sparse, "d-sesparse.vmdk", 0),
                (false, 2, ExtentType::Device, "d-rdm.vmdk", 0),
                (false, 2, ExtentType::Flat, "bare.img", 7),
            ]
        );
        assert!(d.raw_device());
    }

    #[test]
    fn rejects_malformed_lines() {
        for text in [
            "version=1\n",
            "version=9\nRW 1 FLAT \"a\"\n",
            "RW x FLAT \"a\"\n",
            "RW 0 FLAT \"a\"\n",
            "RW 1 FLAT \"a\n",
            "RW 1 FLAT\n",
            "RW 1 BOGUS \"a\"\n",
            "RW 1 FLAT \"a\" x\n",
            "CID=zz\nRW 1 FLAT \"a\"\n",
        ] {
            assert!(parse(text.as_bytes()).is_err(), "{text:?}");
        }
        assert!(looks_like(b"# Disk DescriptorFile\n"));
        assert!(looks_like(b"\n# c\nversion = 1\ncreateType=\"vmfs\"\n"));
        assert!(!looks_like(b"version=1\n"));
        assert!(!looks_like(b"KDMV\x01\0\0\0"));
    }
}
