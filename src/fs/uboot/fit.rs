//! FIT (flattened image tree) model: a device tree whose `/images` nodes
//! hold or point at payloads and whose `/configurations` nodes group them.
//!
//! ```text
//! /images/<name>          data | data-offset + data-size | data-position + data-size
//!                         type, arch, os, compression, load, entry
//!   hash*                 algo, value
//!   signature*            algo, key-name-hint, padding, value
//!   cipher                algo, key-name-hint, iv-name-hint | iv
//! /configurations         default
//!   <name>                kernel, ramdisk, fdt (base then overlays), loadables, ...
//!     signature*          as above plus sign-images, hashed-nodes, hashed-strings
//! ```
//!
//! `data-offset` counts from the end of the tree rounded up to four bytes,
//! `data-position` from the start of the FIT.

use super::fdt::{DevSource, Fdt, FdtHeader};
use crate::block::BlockDevice;
use crate::{Error, Result};

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("uboot: FIT: {reason}"))
}

/// A byte range of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub offset: u64,
    pub len: u64,
}

/// A `hash*` node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitHash {
    /// Node name, e.g. `hash-1`.
    pub node: String,
    /// `crc16-ccitt`, `crc32`, `md5`, `sha1`, `sha256`, `sha384` or `sha512`.
    pub algo: String,
    pub value: Vec<u8>,
    /// The node carries `ignore`; U-Boot then skips the comparison.
    pub ignore: bool,
}

/// A `signature*` node of an image or a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitSignature {
    /// Node name, e.g. `signature-1`.
    pub node: String,
    /// Absolute path of the node.
    pub path: String,
    /// `<hash>,<crypto>`, e.g. `sha256,rsa2048`.
    pub algo: String,
    pub key_name_hint: Option<String>,
    /// `pkcs-1.5` (the default when absent) or `pss`.
    pub padding: Option<String>,
    pub value: Vec<u8>,
    /// Configuration signatures: the image kinds the signer was asked to cover.
    pub sign_images: Vec<String>,
    /// Configuration signatures: paths of the nodes the signature covers.
    pub hashed_nodes: Vec<String>,
    /// Configuration signatures: offset and size of the covered part of the
    /// strings block.
    pub hashed_strings: Option<(u32, u32)>,
    pub signer_name: Option<String>,
    pub signer_version: Option<String>,
    pub timestamp: Option<u32>,
}

/// A `cipher` node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitCipher {
    /// `aes128`, `aes192` or `aes256` (CBC).
    pub algo: String,
    pub key_name_hint: Option<String>,
    pub iv_name_hint: Option<String>,
    /// The IV when `mkimage` generated one instead of using a named IV.
    pub iv: Option<Vec<u8>>,
}

/// One node below `/images`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitImage {
    /// Node name.
    pub name: String,
    pub description: Option<String>,
    /// `type`, e.g. `kernel`, `ramdisk`, `flat_dt`, `script`, `firmware`.
    pub image_type: Option<String>,
    pub arch: Option<String>,
    pub os: Option<String>,
    /// `compression`, verbatim.
    pub compression: Option<String>,
    pub load: Option<u64>,
    pub entry: Option<u64>,
    /// Where the stored payload lives; `None` when the node has no data.
    pub data: Option<Extent>,
    /// The payload sits outside the tree (`data-offset` / `data-position`).
    pub external: bool,
    /// `data-size-unciphered`: payload size before encryption padding.
    pub unciphered_size: Option<u64>,
    pub hashes: Vec<FitHash>,
    pub signatures: Vec<FitSignature>,
    pub cipher: Option<FitCipher>,
}

/// One node below `/configurations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitConfig {
    pub name: String,
    pub description: Option<String>,
    pub kernel: Option<String>,
    pub ramdisk: Option<String>,
    /// The base device tree followed by its overlays.
    pub fdt: Vec<String>,
    pub loadables: Vec<String>,
    pub firmware: Option<String>,
    pub fpga: Option<String>,
    pub standalone: Option<String>,
    pub script: Option<String>,
    pub compatible: Vec<String>,
    pub signatures: Vec<FitSignature>,
}

impl FitConfig {
    /// The device tree overlays applied on top of the base tree.
    pub fn overlays(&self) -> &[String] {
        self.fdt.get(1..).unwrap_or_default()
    }

    /// Every image name the configuration refers to.
    pub fn images(&self) -> Vec<&str> {
        [
            &self.kernel,
            &self.ramdisk,
            &self.firmware,
            &self.fpga,
            &self.standalone,
            &self.script,
        ]
        .into_iter()
        .flatten()
        .chain(&self.fdt)
        .chain(&self.loadables)
        .map(String::as_str)
        .collect()
    }
}

/// A parsed FIT image.
#[derive(Debug, Clone)]
pub struct Fit {
    /// Device offset of the FIT.
    pub offset: u64,
    pub header: FdtHeader,
    pub description: Option<String>,
    /// Build time (seconds since the epoch) from the root `timestamp`.
    pub timestamp: Option<u32>,
    pub images: Vec<FitImage>,
    pub configurations: Vec<FitConfig>,
    /// `/configurations/default`.
    pub default_config: Option<String>,
    /// Bytes from `offset` to the end of the tree or of the last external
    /// payload, whichever is later.
    pub size: u64,
    #[cfg_attr(not(feature = "uboot-sig"), allow(dead_code))]
    pub(crate) fdt: Fdt,
}

impl Fit {
    /// The configuration named by `default`.
    pub fn default_configuration(&self) -> Option<&FitConfig> {
        let name = self.default_config.as_deref()?;
        self.configurations.iter().find(|c| c.name == name)
    }

    pub(crate) fn parse(dev: &mut dyn BlockDevice, offset: u64) -> Result<Self> {
        let total = dev.total_size();
        let fdt = Fdt::parse(&mut DevSource(dev), offset)?;
        let root = 0;
        let images_node = fdt
            .child(root, "images")
            .ok_or_else(|| invalid("no /images node"))?;
        let tree_len = u64::from(fdt.header.total_size);
        // External payloads start after the tree, rounded up to four bytes.
        let external_base = offset
            .checked_add(tree_len.div_ceil(4) * 4)
            .ok_or_else(|| invalid("offset overflow"))?;
        let mut size = tree_len;
        let mut images = Vec::new();
        for &node in fdt.children(images_node) {
            let mut external = false;
            let data = if let Some(p) = fdt.prop(node, "data") {
                Some(Extent {
                    offset: offset + u64::from(p.off),
                    len: u64::from(p.len),
                })
            } else {
                let start = match (
                    fdt.uint(node, "data-position"),
                    fdt.uint(node, "data-offset"),
                ) {
                    (Some(pos), _) => offset.checked_add(pos),
                    (None, Some(off)) => external_base.checked_add(off),
                    (None, None) => None,
                };
                match (start, fdt.uint(node, "data-size")) {
                    (Some(start), Some(len)) => {
                        external = true;
                        let end = start
                            .checked_add(len)
                            .filter(|&e| e <= total)
                            .ok_or_else(|| invalid("external data lies outside the device"))?;
                        size = size.max(end - offset);
                        Some(Extent { offset: start, len })
                    }
                    (None, None) => None,
                    _ => return Err(invalid("incomplete external data reference")),
                }
            };
            let mut image = FitImage {
                name: fdt.name(node).to_string(),
                description: fdt.string(node, "description"),
                image_type: fdt.string(node, "type"),
                arch: fdt.string(node, "arch"),
                os: fdt.string(node, "os"),
                compression: fdt.string(node, "compression"),
                load: fdt.uint(node, "load"),
                entry: fdt.uint(node, "entry"),
                data,
                external,
                unciphered_size: fdt.uint(node, "data-size-unciphered"),
                hashes: Vec::new(),
                signatures: Vec::new(),
                cipher: None,
            };
            for &sub in fdt.children(node) {
                let name = fdt.name(sub);
                if name.starts_with("hash") {
                    image.hashes.push(FitHash {
                        node: name.to_string(),
                        algo: fdt.string(sub, "algo").unwrap_or_default(),
                        value: fdt.bytes(sub, "value").unwrap_or_default().to_vec(),
                        ignore: fdt.prop(sub, "ignore").is_some(),
                    });
                } else if name.starts_with("signature") {
                    image.signatures.push(signature(&fdt, sub));
                } else if name.starts_with("cipher") && image.cipher.is_none() {
                    image.cipher = Some(FitCipher {
                        algo: fdt.string(sub, "algo").unwrap_or_default(),
                        key_name_hint: fdt.string(sub, "key-name-hint"),
                        iv_name_hint: fdt.string(sub, "iv-name-hint"),
                        iv: fdt.bytes(sub, "iv").map(<[u8]>::to_vec),
                    });
                }
            }
            images.push(image);
        }
        let mut configurations = Vec::new();
        let mut default_config = None;
        if let Some(confs) = fdt.child(root, "configurations") {
            default_config = fdt.string(confs, "default");
            for &node in fdt.children(confs) {
                configurations.push(FitConfig {
                    name: fdt.name(node).to_string(),
                    description: fdt.string(node, "description"),
                    kernel: fdt.string(node, "kernel"),
                    ramdisk: fdt.string(node, "ramdisk"),
                    fdt: fdt.strings(node, "fdt"),
                    loadables: fdt.strings(node, "loadables"),
                    firmware: fdt.string(node, "firmware"),
                    fpga: fdt.string(node, "fpga"),
                    standalone: fdt.string(node, "standalone"),
                    script: fdt.string(node, "script"),
                    compatible: fdt.strings(node, "compatible"),
                    signatures: fdt
                        .children(node)
                        .iter()
                        .filter(|&&s| fdt.name(s).starts_with("signature"))
                        .map(|&s| signature(&fdt, s))
                        .collect(),
                });
            }
        }
        Ok(Self {
            offset,
            header: fdt.header,
            description: fdt.string(root, "description"),
            timestamp: fdt.uint(root, "timestamp").map(|t| t as u32),
            images,
            configurations,
            default_config,
            size,
            fdt,
        })
    }

    /// The bytes a configuration signature covers: the tree regions selected
    /// by `hashed-nodes`, then the signed prefix of the strings block.
    #[cfg(feature = "uboot-sig")]
    pub(crate) fn signed_regions(
        &self,
        dev: &mut dyn BlockDevice,
        sig: &FitSignature,
    ) -> Result<Vec<u8>> {
        /// Properties that `mkimage -E` moves or adds after signing.
        const EXCLUDE: [&str; 4] = ["data", "data-size", "data-position", "data-offset"];
        /// A signed region is metadata; refuse anything payload-sized.
        const MAX_SIGNED: u64 = 64 << 20;
        let h = &self.fdt.header;
        let mut ranges: Vec<(u64, u64)> = self
            .fdt
            .regions(&sig.hashed_nodes, &EXCLUDE)
            .into_iter()
            .map(|(off, len)| (u64::from(h.off_dt_struct) + u64::from(off), u64::from(len)))
            .collect();
        if let Some((_, len)) = sig.hashed_strings {
            if len > h.size_dt_strings {
                return Err(invalid("hashed-strings exceeds the strings block"));
            }
            ranges.push((u64::from(h.off_dt_strings), u64::from(len)));
        }
        let total: u64 = ranges.iter().map(|r| r.1).sum();
        if total > MAX_SIGNED {
            return Err(invalid("signed region is too large"));
        }
        let mut msg = vec![0u8; total as usize];
        let mut at = 0usize;
        for (off, len) in ranges {
            let end = at + len as usize;
            let dst = msg
                .get_mut(at..end)
                .ok_or_else(|| invalid("bad signed region"))?;
            if off + len > u64::from(h.total_size) {
                return Err(invalid("signed region lies outside the tree"));
            }
            dev.read_at(self.offset + off, dst)?;
            at = end;
        }
        Ok(msg)
    }
}

fn signature(fdt: &Fdt, node: usize) -> FitSignature {
    FitSignature {
        node: fdt.name(node).to_string(),
        path: fdt.path(node),
        algo: fdt.string(node, "algo").unwrap_or_default(),
        key_name_hint: fdt.string(node, "key-name-hint"),
        padding: fdt.string(node, "padding"),
        value: fdt.bytes(node, "value").unwrap_or_default().to_vec(),
        sign_images: fdt.strings(node, "sign-images"),
        hashed_nodes: fdt.strings(node, "hashed-nodes"),
        hashed_strings: fdt
            .bytes(node, "hashed-strings")
            .filter(|b| b.len() == 8)
            .map(|b| (super::fdt::be32(b, 0), super::fdt::be32(b, 4))),
        signer_name: fdt.string(node, "signer-name"),
        signer_version: fdt.string(node, "signer-version"),
        timestamp: fdt.uint(node, "timestamp").map(|t| t as u32),
    }
}
