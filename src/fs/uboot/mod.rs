//! Read U-Boot images: legacy `uImage` containers and FIT images.
//!
//! ```text
//! legacy   magic 27051956 | header CRC | time | size | load | entry |
//!          data CRC | os | arch | type | compression | name[32] | data
//!   multi  data = size[n] 0 | part 0 pad4 | part 1 pad4 | ...
//!   script data = length 0 | text
//! FIT      a device tree (d00dfeed), see `fit`
//! ```
//!
//! Every legacy field is big-endian; both CRCs are plain CRC-32, the header
//! one computed with its own field zeroed.
//!
//! The image is presented as a flat directory. Each file is the *decoded*
//! view of one component: decrypted (FIT `cipher` nodes, with a supplied
//! key) and decompressed according to the declared compression. The stored
//! bytes are available through [`Uboot::open_raw`]. Several containers may
//! follow each other in one blob (optionally separated by `00`/`ff`
//! padding); bytes after the last one are reported by [`Uboot::trailing`].
//!
//! File names: `image-<n>` for the n-th container when it is a legacy image
//! (`image-<n>.<k>` for the parts of a multi-file image), the `/images`
//! node name for FIT components (prefixed `fit-<n>.` when the FIT is not the
//! first container).
//!
//! Integrity: the legacy header CRC is checked at open. Payload checks —
//! the legacy data CRC, FIT hash nodes and required signatures — run the
//! first time a component is opened or sized and fail that operation;
//! [`Options::lenient`] turns them off.

mod codec;
mod fdt;
mod fit;
mod keys;
#[cfg(feature = "uboot-sig")]
mod sig;

pub use codec::Compression;
pub use fdt::FdtHeader;
pub use fit::{Extent, Fit, FitCipher, FitConfig, FitHash, FitImage, FitSignature};
pub use keys::{CipherKey, ControlKeys, EcCurve, KeyMaterial, PublicKey, Required, RequiredMode};

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use purecrypto::cipher::{Aes128, Aes192, Aes256, BlockCipher, Cbc};
use purecrypto::hash::{Digest, Md5, Sha1, Sha256, Sha384, Sha512};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

readonly_filesystem!(Uboot, "uboot");

/// Magic of a legacy image header.
pub const LEGACY_MAGIC: u32 = 0x2705_1956;
const LEGACY_HEADER: u64 = 64;
const IH_TYPE_MULTI: u8 = 4;
const IH_TYPE_SCRIPT: u8 = 6;
/// Most containers accepted in one blob.
const MAX_CONTAINERS: usize = 1024;
/// Most parts accepted in one multi-file image.
const MAX_PARTS: usize = 4096;
/// Longest run of `00`/`ff` padding skipped between containers.
const MAX_GAP: u64 = 1 << 20;
/// Structure tokens examined when deciding whether a device tree is a FIT.
const PROBE_TOKENS: usize = 256;
const CHUNK: usize = 64 * 1024;
/// Decoded payloads kept in memory between opens.
const CACHE_BYTES: usize = 64 << 20;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("uboot: {reason}"))
}

fn be32(buf: &[u8], off: usize) -> u32 {
    fdt::be32(buf, off)
}

/// How an image is opened.
#[derive(Debug, Clone)]
pub struct Options {
    /// Skip payload verification (legacy data CRC, FIT hashes, required
    /// signatures). The legacy header CRC is still required.
    pub lenient: bool,
    /// Public keys for FIT signatures. A key with `required` set must have
    /// signed every component that is opened.
    pub keys: Vec<PublicKey>,
    /// How keys required for configurations combine.
    pub required_mode: RequiredMode,
    /// Keys for FIT `cipher` nodes.
    pub cipher_keys: Vec<CipherKey>,
    /// Upper bound on the decoded size of one component.
    pub max_decoded_size: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            lenient: false,
            keys: Vec::new(),
            required_mode: RequiredMode::All,
            cipher_keys: Vec::new(),
            max_decoded_size: 1 << 30,
        }
    }
}

impl Options {
    /// Take the public keys, required mode and cipher keys of a control
    /// device tree.
    pub fn with_control_keys(mut self, keys: ControlKeys) -> Self {
        self.keys.extend(keys.keys);
        self.required_mode = keys.required_mode;
        self.cipher_keys.extend(keys.cipher_keys);
        self
    }
}

/// A legacy image header and the layout of its data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyImage {
    /// Device offset of the header.
    pub offset: u64,
    pub header_crc: u32,
    /// Build time, seconds since the epoch.
    pub time: u32,
    /// Size of the data that follows the header.
    pub size: u32,
    pub load: u32,
    pub entry: u32,
    pub data_crc: u32,
    /// `IH_OS_*`.
    pub os: u8,
    /// `IH_ARCH_*`.
    pub arch: u8,
    /// `IH_TYPE_*`.
    pub image_type: u8,
    /// `IH_COMP_*`.
    pub compression: u8,
    /// Image name (at most 32 bytes on disk).
    pub name: String,
    /// The components: the whole data, the parts of a multi-file image, or
    /// the text of a script.
    pub parts: Vec<Extent>,
}

impl LegacyImage {
    /// The whole data area.
    pub fn data(&self) -> Extent {
        Extent {
            offset: self.offset + LEGACY_HEADER,
            len: u64::from(self.size),
        }
    }

    /// `mkimage` name of the operating system.
    pub fn os_name(&self) -> &'static str {
        const NAMES: [&str; 30] = [
            "invalid",
            "openbsd",
            "netbsd",
            "freebsd",
            "4_4bsd",
            "linux",
            "svr4",
            "esix",
            "solaris",
            "irix",
            "sco",
            "dell",
            "ncr",
            "lynxos",
            "vxworks",
            "psos",
            "qnx",
            "u-boot",
            "rtems",
            "artos",
            "unity",
            "integrity",
            "ose",
            "plan9",
            "openrtos",
            "arm-trusted-firmware",
            "tee",
            "opensbi",
            "efi",
            "elf",
        ];
        NAMES
            .get(usize::from(self.os))
            .copied()
            .unwrap_or("unknown")
    }

    /// `mkimage` name of the CPU architecture.
    pub fn arch_name(&self) -> &'static str {
        const NAMES: [&str; 27] = [
            "invalid",
            "alpha",
            "arm",
            "x86",
            "ia64",
            "mips",
            "mips64",
            "powerpc",
            "s390",
            "sh",
            "sparc",
            "sparc64",
            "m68k",
            "nios",
            "microblaze",
            "nios2",
            "blackfin",
            "avr32",
            "st200",
            "sandbox",
            "nds32",
            "or1k",
            "arm64",
            "arc",
            "x86_64",
            "xtensa",
            "riscv",
        ];
        NAMES
            .get(usize::from(self.arch))
            .copied()
            .unwrap_or("unknown")
    }

    /// `mkimage` name of the image type.
    pub fn type_name(&self) -> &'static str {
        const NAMES: [&str; 47] = [
            "invalid",
            "standalone",
            "kernel",
            "ramdisk",
            "multi",
            "firmware",
            "script",
            "filesystem",
            "flat_dt",
            "kwbimage",
            "imximage",
            "ublimage",
            "omapimage",
            "aisimage",
            "kernel_noload",
            "pblimage",
            "mxsimage",
            "gpimage",
            "atmelimage",
            "socfpgaimage",
            "x86_setup",
            "lpc32xximage",
            "loadable",
            "rkimage",
            "rksd",
            "rkspi",
            "zynqimage",
            "zynqmpimage",
            "zynqmpbif",
            "fpga",
            "vybridimage",
            "tee",
            "firmware_ivt",
            "pmmc",
            "stm32image",
            "socfpgaimage_v1",
            "mtk_image",
            "imx8mimage",
            "imx8image",
            "copro",
            "sunxi_egon",
            "sunxi_toc0",
            "fdt_legacy",
            "spkgimage",
            "sfspl",
            "tfa-bl31",
            "stm32imagev2",
        ];
        NAMES
            .get(usize::from(self.image_type))
            .copied()
            .unwrap_or("unknown")
    }

    /// The declared compression.
    pub fn compression_kind(&self) -> Compression {
        Compression::from_id(self.compression)
    }

    /// Whether the data is a size table followed by several parts.
    pub fn is_multi(&self) -> bool {
        self.image_type == IH_TYPE_MULTI
    }

    /// Whether the data is a boot script.
    pub fn is_script(&self) -> bool {
        self.image_type == IH_TYPE_SCRIPT
    }

    /// Parse and validate the header at `offset`. `Ok(None)` when there is
    /// no legacy image there (bad magic, bad header CRC, data cut short).
    fn parse(dev: &mut dyn BlockDevice, offset: u64) -> Result<Option<Self>> {
        let total = dev.total_size();
        if total.saturating_sub(offset) < LEGACY_HEADER {
            return Ok(None);
        }
        let mut raw = [0u8; LEGACY_HEADER as usize];
        dev.read_at(offset, &mut raw)?;
        if be32(&raw, 0) != LEGACY_MAGIC {
            return Ok(None);
        }
        let header_crc = be32(&raw, 4);
        let mut zeroed = raw;
        zeroed[4..8].fill(0);
        if crate::crc::crc32(&zeroed) != header_crc {
            return Ok(None);
        }
        let size = be32(&raw, 12);
        let data = offset + LEGACY_HEADER;
        if u64::from(size) > total - data {
            return Ok(None);
        }
        let name = &raw[32..64];
        let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
        let mut image = Self {
            offset,
            header_crc,
            time: be32(&raw, 8),
            size,
            load: be32(&raw, 16),
            entry: be32(&raw, 20),
            data_crc: be32(&raw, 24),
            os: raw[28],
            arch: raw[29],
            image_type: raw[30],
            compression: raw[31],
            name: String::from_utf8_lossy(name).into_owned(),
            parts: Vec::new(),
        };
        let whole = image.data();
        image.parts = if image.is_multi() {
            multi_parts(dev, whole)?.ok_or_else(|| invalid("bad multi-file size table"))?
        } else if image.is_script() {
            // A script is laid out like a multi-file image with one part.
            // Images made by hand without the table are served whole.
            match multi_parts(dev, whole)? {
                Some(parts) if !parts.is_empty() => parts,
                _ => vec![whole],
            }
        } else {
            vec![whole]
        };
        Ok(Some(image))
    }
}

/// Decode the size table of a multi-file image. `Ok(None)` when the table
/// or a part does not fit in `data`.
fn multi_parts(dev: &mut dyn BlockDevice, data: Extent) -> Result<Option<Vec<Extent>>> {
    let mut sizes = Vec::new();
    let mut pos = 0u64;
    let mut word = [0u8; 4];
    loop {
        if pos + 4 > data.len || sizes.len() > MAX_PARTS {
            return Ok(None);
        }
        dev.read_at(data.offset + pos, &mut word)?;
        pos += 4;
        match u32::from_be_bytes(word) {
            0 => break,
            n => sizes.push(u64::from(n)),
        }
    }
    let mut parts = Vec::with_capacity(sizes.len());
    for len in sizes {
        if len > data.len.saturating_sub(pos) {
            return Ok(None);
        }
        parts.push(Extent {
            offset: data.offset + pos,
            len,
        });
        // Parts are padded to four bytes; the last one need not be.
        pos = (pos + len).div_ceil(4) * 4;
    }
    Ok(Some(parts))
}

/// One container of the blob.
#[derive(Debug, Clone)]
pub enum Container {
    Legacy(LegacyImage),
    Fit(Box<Fit>),
}

impl Container {
    /// Device range the container occupies.
    pub fn extent(&self) -> Extent {
        match self {
            Self::Legacy(l) => Extent {
                offset: l.offset,
                len: LEGACY_HEADER + u64::from(l.size),
            },
            Self::Fit(f) => Extent {
                offset: f.offset,
                len: f.size,
            },
        }
    }
}

/// One file of the flat root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// File name in the root directory.
    pub name: String,
    /// Index into [`Uboot::containers`].
    pub container: usize,
    /// Index of the part (legacy) or of the `/images` node (FIT).
    pub index: usize,
    /// The stored payload; `None` for a FIT image node without data.
    pub stored: Option<Extent>,
    /// Declared compression; `Err` holds a name this reader does not know.
    pub compression: core::result::Result<Compression, String>,
    /// The payload is encrypted (FIT `cipher` node).
    pub ciphered: bool,
}

/// What a signature node signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedTarget {
    /// The stored payload of the named image.
    Image(String),
    /// The named configuration and the nodes listed in `hashed-nodes`.
    Configuration(String),
}

/// Outcome of checking one signature node against the supplied keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureResult {
    /// The names of the supplied keys that verify the signature.
    Verified { keys: Vec<String> },
    /// No key was supplied.
    NoKey,
    /// No supplied key verifies the signature.
    Failed(String),
    /// The algorithm or key kind cannot be checked by this build.
    Unsupported(String),
}

/// One signature node and its verification outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureStatus {
    /// Index into [`Uboot::containers`].
    pub container: usize,
    /// Absolute path of the signature node.
    pub path: String,
    pub target: SignedTarget,
    pub algo: String,
    pub key_name_hint: Option<String>,
    /// For configurations: the node paths the signature covers.
    pub hashed_nodes: Vec<String>,
    pub result: SignatureResult,
    /// Indices into `Options::keys` of the verifying keys.
    verified_by: Vec<usize>,
}

struct Node {
    attrs: FileAttrs,
}

/// An opened U-Boot image blob.
pub struct Uboot {
    total: u64,
    opts: Options,
    containers: Vec<Container>,
    members: Vec<Member>,
    trailing: Extent,
    /// Per member: payload verification already passed.
    checked: Vec<bool>,
    /// Per member: decoded size, once known.
    sizes: Vec<Option<u64>>,
    /// Per member: decoded payload of transformed components.
    cache: Vec<Option<Arc<Vec<u8>>>>,
    cache_bytes: usize,
    /// Per container: data CRC (legacy) already passed.
    data_ok: Vec<bool>,
    /// Per container: configuration signature outcomes, once computed.
    conf_sigs: Vec<Option<Vec<SignatureStatus>>>,
}

/// Whether the device starts with a legacy image (valid header CRC) or a
/// FIT (a device tree with an `/images` node).
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let total = dev.total_size();
    if total < 4 {
        return Ok(false);
    }
    let mut magic = [0u8; 4];
    dev.read_at(0, &mut magic)?;
    match u32::from_be_bytes(magic) {
        LEGACY_MAGIC => {
            let mut raw = [0u8; LEGACY_HEADER as usize];
            if total < LEGACY_HEADER {
                return Ok(false);
            }
            dev.read_at(0, &mut raw)?;
            let stored = be32(&raw, 4);
            raw[4..8].fill(0);
            Ok(crate::crc::crc32(&raw) == stored)
        }
        fdt::MAGIC => Ok(is_fit(dev, 0)),
        _ => Ok(false),
    }
}

fn is_fit(dev: &mut dyn BlockDevice, offset: u64) -> bool {
    fdt::top_level_nodes(&mut fdt::DevSource(dev), offset, PROBE_TOKENS)
        .iter()
        .any(|n| n == "images")
}

/// Open a U-Boot image; see [`Uboot::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Uboot> {
    Uboot::open(dev)
}

/// Streaming digest for one FIT hash algorithm.
enum Hasher {
    Crc16(u16),
    Crc32(u32),
    Md5(Md5),
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    fn new(algo: &str) -> Option<Self> {
        Some(match algo {
            "crc16-ccitt" => Self::Crc16(0),
            "crc32" => Self::Crc32(0),
            "md5" => Self::Md5(Md5::new()),
            "sha1" => Self::Sha1(Sha1::new()),
            "sha256" => Self::Sha256(Sha256::new()),
            "sha384" => Self::Sha384(Sha384::new()),
            "sha512" => Self::Sha512(Sha512::new()),
            _ => return None,
        })
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Crc16(crc) => *crc = crc16_ccitt(*crc, data),
            Self::Crc32(crc) => *crc = crate::crc::crc32_append(*crc, data),
            Self::Md5(h) => h.update(data),
            Self::Sha1(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Self::Crc16(crc) => crc.to_be_bytes().to_vec(),
            Self::Crc32(crc) => crc.to_be_bytes().to_vec(),
            Self::Md5(h) => h.finalize().as_ref().to_vec(),
            Self::Sha1(h) => h.finalize().as_ref().to_vec(),
            Self::Sha256(h) => h.finalize().as_ref().to_vec(),
            Self::Sha384(h) => h.finalize().as_ref().to_vec(),
            Self::Sha512(h) => h.finalize().as_ref().to_vec(),
        }
    }
}

/// CRC-16/XMODEM (polynomial 0x1021, most significant bit first, no
/// reflection or final XOR), which U-Boot calls `crc16-ccitt`.
fn crc16_ccitt(mut crc: u16, data: &[u8]) -> u16 {
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                crc << 1 ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Feed `extent` of the device to `f` in chunks.
fn scan(dev: &mut dyn BlockDevice, extent: Extent, mut f: impl FnMut(&[u8])) -> Result<()> {
    let mut buf = vec![0u8; (extent.len.min(CHUNK as u64)) as usize];
    let mut done = 0u64;
    while done < extent.len {
        let n = (extent.len - done).min(CHUNK as u64) as usize;
        let chunk = buf.get_mut(..n).unwrap_or_default();
        dev.read_at(extent.offset + done, chunk)?;
        f(chunk);
        done += n as u64;
    }
    Ok(())
}

fn read_extent(dev: &mut dyn BlockDevice, extent: Extent) -> Result<Vec<u8>> {
    // The extent was validated against the device size.
    let len = usize::try_from(extent.len).map_err(|_| invalid("component is too large"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(len)
        .map_err(|_| invalid("component is too large to load"))?;
    buf.resize(len, 0);
    dev.read_at(extent.offset, &mut buf)?;
    Ok(buf)
}

fn safe_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect();
    match cleaned.as_str() {
        "" => "image".into(),
        "." | ".." => cleaned.replace('.', "_"),
        _ => cleaned,
    }
}

/// What a component decodes to.
enum Decoded {
    /// Stored bytes are the decoded bytes.
    Stored(Extent),
    Mem(Arc<Vec<u8>>),
}

impl Decoded {
    fn len(&self) -> u64 {
        match self {
            Self::Stored(e) => e.len,
            Self::Mem(m) => m.len() as u64,
        }
    }
}

impl Uboot {
    /// Open with default [`Options`]: payloads are verified, no keys.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open with explicit options (keys, lenient verification).
    pub fn open_with(dev: &mut dyn BlockDevice, opts: Options) -> Result<Self> {
        if cfg!(not(feature = "uboot-sig")) && opts.keys.iter().any(|k| k.required.is_some()) {
            return Err(Error::Unsupported(
                "uboot: required signature keys need fstool built with `--features uboot-sig`"
                    .into(),
            ));
        }
        let total = dev.total_size();
        let mut containers = Vec::new();
        let mut members: Vec<Member> = Vec::new();
        let mut pos = 0u64;
        let mut end = 0u64;
        while containers.len() < MAX_CONTAINERS && total.saturating_sub(pos) >= 4 {
            let mut magic = [0u8; 4];
            dev.read_at(pos, &mut magic)?;
            let index = containers.len();
            let first = index == 0;
            let container = match u32::from_be_bytes(magic) {
                LEGACY_MAGIC => match LegacyImage::parse(dev, pos) {
                    Ok(Some(image)) => Container::Legacy(image),
                    Ok(None) if first => {
                        return Err(invalid(
                            "legacy header is corrupt (CRC mismatch) or its data is cut short",
                        ));
                    }
                    Err(e) if first => return Err(e),
                    _ => break,
                },
                fdt::MAGIC if first || is_fit(dev, pos) => match Fit::parse(dev, pos) {
                    Ok(fit) => Container::Fit(Box::new(fit)),
                    Err(e) if first => return Err(e),
                    Err(_) => break,
                },
                _ if first => return Err(invalid("not a legacy or FIT image")),
                _ => break,
            };
            let mut add = |name: String, part: usize, stored, compression, ciphered| {
                let mut unique = name.clone();
                let mut n = 1;
                while members.iter().any(|m| m.name == unique) {
                    unique = format!("{name}~{n}");
                    n += 1;
                }
                members.push(Member {
                    name: unique,
                    container: index,
                    index: part,
                    stored,
                    compression,
                    ciphered,
                });
            };
            match &container {
                Container::Legacy(l) => {
                    let single = l.parts.len() == 1 && !l.is_multi();
                    for (k, part) in l.parts.iter().enumerate() {
                        let name = if single {
                            format!("image-{index}")
                        } else {
                            format!("image-{index}.{k}")
                        };
                        // Only the first part (the OS image) is compressed.
                        let comp = if k == 0 {
                            l.compression_kind()
                        } else {
                            Compression::None
                        };
                        add(name, k, Some(*part), Ok(comp), false);
                    }
                }
                Container::Fit(f) => {
                    for (k, image) in f.images.iter().enumerate() {
                        let name = if first {
                            safe_name(&image.name)
                        } else {
                            format!("fit-{index}.{}", safe_name(&image.name))
                        };
                        let comp = match image.compression.as_deref() {
                            None => Ok(Compression::None),
                            Some(c) => Compression::from_name(c).ok_or_else(|| c.to_string()),
                        };
                        add(name, k, image.data, comp, image.cipher.is_some());
                    }
                }
            }
            let extent = container.extent();
            containers.push(container);
            end = extent.offset + extent.len;
            pos = end + padding_after(dev, end, total)?;
        }
        if containers.is_empty() {
            return Err(invalid("not a legacy or FIT image"));
        }
        let n = members.len();
        Ok(Self {
            total,
            opts,
            data_ok: vec![false; containers.len()],
            conf_sigs: vec![None; containers.len()],
            containers,
            members,
            trailing: Extent {
                offset: end,
                len: total - end,
            },
            checked: vec![false; n],
            sizes: vec![None; n],
            cache: vec![None; n],
            cache_bytes: 0,
        })
    }

    /// The containers found in the blob, in order.
    pub fn containers(&self) -> &[Container] {
        &self.containers
    }

    /// The files of the root directory, in order.
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// The bytes after the last container (padding included).
    pub fn trailing(&self) -> Extent {
        self.trailing
    }

    /// The first FIT in the blob, if any.
    pub fn fit(&self) -> Option<&Fit> {
        self.containers.iter().find_map(|c| match c {
            Container::Fit(f) => Some(&**f),
            Container::Legacy(_) => None,
        })
    }

    /// The first legacy image in the blob, if any.
    pub fn legacy(&self) -> Option<&LegacyImage> {
        self.containers.iter().find_map(|c| match c {
            Container::Legacy(l) => Some(l),
            Container::Fit(_) => None,
        })
    }

    fn index_of(&self, path: &str) -> Result<Option<usize>> {
        let mut parts = path.split('/').filter(|s| !s.is_empty() && *s != ".");
        let Some(name) = parts.next() else {
            return Ok(None);
        };
        let missing = || Error::InvalidArgument(format!("uboot: missing {path:?}"));
        if parts.next().is_some() {
            return Err(missing());
        }
        self.members
            .iter()
            .position(|m| m.name == name)
            .map(Some)
            .ok_or_else(missing)
    }

    fn member_index(&self, path: &str) -> Result<usize> {
        self.index_of(path)?
            .ok_or_else(|| Error::InvalidArgument("uboot: expected a regular file".into()))
    }

    fn stored(&self, idx: usize) -> Result<Extent> {
        self.members
            .get(idx)
            .and_then(|m| m.stored)
            .ok_or_else(|| invalid("image node has no data"))
    }

    fn mtime(&self, idx: usize) -> u32 {
        match self
            .members
            .get(idx)
            .and_then(|m| self.containers.get(m.container))
        {
            Some(Container::Legacy(l)) => l.time,
            Some(Container::Fit(f)) => f.timestamp.unwrap_or(0),
            None => 0,
        }
    }

    /// Open the stored (still compressed, still encrypted) payload of a
    /// root file. No verification is performed.
    pub fn open_raw<'a>(&self, dev: &'a mut dyn BlockDevice, path: &str) -> Result<FileReader<'a>> {
        let extent = self.stored(self.member_index(path)?)?;
        Ok(FileReader {
            dev,
            src: Source::Dev(extent.offset),
            len: extent.len,
            pos: 0,
        })
    }

    /// Run the payload checks of a root file now: the legacy data CRC, or
    /// the FIT hash nodes and required signatures. Ignores
    /// [`Options::lenient`].
    pub fn verify(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<()> {
        let idx = self.member_index(path)?;
        self.check(dev, idx, None)
    }

    /// Verification outcome of every signature node in the blob against
    /// the supplied keys.
    pub fn signatures(&mut self, dev: &mut dyn BlockDevice) -> Result<Vec<SignatureStatus>> {
        let mut out = Vec::new();
        for c in 0..self.containers.len() {
            let count = match self.containers.get(c) {
                Some(Container::Fit(f)) => f.images.len(),
                _ => continue,
            };
            for i in 0..count {
                out.extend(self.image_signatures(dev, c, i, None)?);
            }
            out.extend(self.conf_signatures(dev, c)?.iter().cloned());
        }
        Ok(out)
    }

    /// Check one signature against every supplied key.
    fn judge(
        &self,
        container: usize,
        target: SignedTarget,
        sig: &FitSignature,
        msg: Option<&[u8]>,
    ) -> SignatureStatus {
        let mut status = SignatureStatus {
            container,
            path: sig.path.clone(),
            target,
            algo: sig.algo.clone(),
            key_name_hint: sig.key_name_hint.clone(),
            hashed_nodes: sig.hashed_nodes.clone(),
            result: SignatureResult::NoKey,
            verified_by: Vec::new(),
        };
        if self.opts.keys.is_empty() {
            return status;
        }
        #[cfg(not(feature = "uboot-sig"))]
        {
            let _ = msg;
            status.result = SignatureResult::Unsupported(
                "signature verification needs fstool built with `--features uboot-sig`".into(),
            );
        }
        #[cfg(feature = "uboot-sig")]
        {
            let Some(msg) = msg else {
                status.result = SignatureResult::Failed("signed data is unavailable".into());
                return status;
            };
            let mut names = Vec::new();
            let mut unsupported = None;
            for (i, key) in self.opts.keys.iter().enumerate() {
                match sig::verify(key, &sig.algo, sig.padding.as_deref(), msg, &sig.value) {
                    Ok(()) => {
                        status.verified_by.push(i);
                        names.push(key.name.clone());
                    }
                    Err(sig::Failure::Unsupported(why)) => unsupported = Some(why),
                    Err(sig::Failure::Mismatch) => {}
                }
            }
            let hinted = |k: &PublicKey| Some(&k.name) == sig.key_name_hint.as_ref();
            status.result = if !names.is_empty() {
                SignatureResult::Verified { keys: names }
            } else if let Some(why) = unsupported
                && !self.opts.keys.iter().any(hinted)
            {
                SignatureResult::Unsupported(why)
            } else {
                SignatureResult::Failed("no supplied key verifies the signature".into())
            };
        }
        status
    }

    /// Outcomes of the signature nodes of one FIT image. `data` is its
    /// stored payload when the caller already holds it.
    fn image_signatures(
        &self,
        dev: &mut dyn BlockDevice,
        container: usize,
        image: usize,
        data: Option<&[u8]>,
    ) -> Result<Vec<SignatureStatus>> {
        let Some(Container::Fit(fit)) = self.containers.get(container) else {
            return Ok(Vec::new());
        };
        let Some(img) = fit.images.get(image) else {
            return Ok(Vec::new());
        };
        if img.signatures.is_empty() {
            return Ok(Vec::new());
        }
        let loaded;
        let msg = match (data, img.data) {
            _ if self.opts.keys.is_empty() || cfg!(not(feature = "uboot-sig")) => None,
            (Some(d), _) => Some(d),
            (None, Some(extent)) => {
                loaded = read_extent(dev, extent)?;
                Some(loaded.as_slice())
            }
            (None, None) => None,
        };
        Ok(img
            .signatures
            .iter()
            .map(|s| self.judge(container, SignedTarget::Image(img.name.clone()), s, msg))
            .collect())
    }

    /// Outcomes of every configuration signature of one container, cached.
    fn conf_signatures(
        &mut self,
        dev: &mut dyn BlockDevice,
        container: usize,
    ) -> Result<&[SignatureStatus]> {
        if self
            .conf_sigs
            .get(container)
            .is_some_and(|cached| cached.is_none())
        {
            let mut out = Vec::new();
            if let Some(Container::Fit(fit)) = self.containers.get(container) {
                for conf in &fit.configurations {
                    for s in &conf.signatures {
                        #[cfg(feature = "uboot-sig")]
                        let msg = if self.opts.keys.is_empty() {
                            None
                        } else {
                            fit.signed_regions(dev, s).ok()
                        };
                        #[cfg(not(feature = "uboot-sig"))]
                        let msg: Option<Vec<u8>> = {
                            let _ = &dev;
                            None
                        };
                        let target = SignedTarget::Configuration(conf.name.clone());
                        let mut status = self.judge(container, target, s, msg.as_deref());
                        // As in U-Boot, a signature that does not cover its
                        // own configuration node proves nothing.
                        let own = format!("/configurations/{}", conf.name);
                        if !status.verified_by.is_empty() && !s.hashed_nodes.contains(&own) {
                            status.verified_by.clear();
                            status.result = SignatureResult::Failed(
                                "hashed-nodes omits the configuration node".into(),
                            );
                        }
                        out.push(status);
                    }
                }
            }
            if let Some(slot) = self.conf_sigs.get_mut(container) {
                *slot = Some(out);
            }
        }
        Ok(self
            .conf_sigs
            .get(container)
            .and_then(|c| c.as_deref())
            .unwrap_or_default())
    }

    /// Verify the payload of member `idx`. `data` is its stored payload
    /// when the caller already holds it.
    fn check(&mut self, dev: &mut dyn BlockDevice, idx: usize, data: Option<&[u8]>) -> Result<()> {
        if self.checked.get(idx).copied().unwrap_or(false) {
            return Ok(());
        }
        let member = self
            .members
            .get(idx)
            .ok_or_else(|| invalid("no such component"))?;
        let (container, image) = (member.container, member.index);
        let name = member.name.clone();
        match self.containers.get(container) {
            Some(Container::Legacy(l)) => {
                let (area, stored) = (l.data(), l.data_crc);
                if !self.data_ok.get(container).copied().unwrap_or(false) {
                    let mut crc = 0u32;
                    scan(dev, area, |chunk| {
                        crc = crate::crc::crc32_append(crc, chunk);
                    })?;
                    if crc != stored {
                        return Err(invalid(&format!(
                            "{name}: data CRC mismatch (stored {stored:08x}, computed {crc:08x})"
                        )));
                    }
                    if let Some(ok) = self.data_ok.get_mut(container) {
                        *ok = true;
                    }
                }
            }
            Some(Container::Fit(fit)) => {
                let img = fit
                    .images
                    .get(image)
                    .ok_or_else(|| invalid("no such image node"))?;
                let extent = img
                    .data
                    .ok_or_else(|| invalid(&format!("{name}: image node has no data")))?;
                let mut hashers = Vec::new();
                for h in img.hashes.iter().filter(|h| !h.ignore) {
                    let hasher = Hasher::new(&h.algo).ok_or_else(|| {
                        Error::Unsupported(format!(
                            "uboot: {name}: unknown hash algorithm {:?}",
                            h.algo
                        ))
                    })?;
                    hashers.push((hasher, h));
                }
                match data {
                    Some(d) => hashers.iter_mut().for_each(|(h, _)| h.update(d)),
                    None => scan(dev, extent, |chunk| {
                        hashers.iter_mut().for_each(|(h, _)| h.update(chunk));
                    })?,
                }
                for (hasher, h) in hashers {
                    if hasher.finish() != h.value {
                        return Err(invalid(&format!(
                            "{name}: {} mismatch in {}",
                            h.algo, h.node
                        )));
                    }
                }
                self.check_required(dev, container, image, data)?;
            }
            None => return Err(invalid("no such container")),
        }
        if let Some(done) = self.checked.get_mut(idx) {
            *done = true;
        }
        Ok(())
    }

    /// Enforce the required keys for one FIT image.
    fn check_required(
        &mut self,
        dev: &mut dyn BlockDevice,
        container: usize,
        image: usize,
        data: Option<&[u8]>,
    ) -> Result<()> {
        let required: Vec<(usize, Required, String)> = self
            .opts
            .keys
            .iter()
            .enumerate()
            .filter_map(|(i, k)| Some((i, k.required?, k.name.clone())))
            .collect();
        if required.is_empty() {
            return Ok(());
        }
        let (name, paths) = match self.containers.get(container) {
            Some(Container::Fit(fit)) => match fit.images.get(image) {
                Some(img) => {
                    let base = format!("/images/{}", img.name);
                    let hashes: Vec<String> = img
                        .hashes
                        .iter()
                        .filter(|h| !h.ignore)
                        .map(|h| format!("{base}/{}", h.node))
                        .collect();
                    (img.name.clone(), (base, hashes))
                }
                None => return Ok(()),
            },
            _ => return Ok(()),
        };
        let image_sigs = self.image_signatures(dev, container, image, data)?;
        let conf_sigs = self.conf_signatures(dev, container)?.to_vec();
        // A configuration signature authenticates an image when it covers
        // the image node and one of the hash nodes that were just checked.
        let covers = |s: &SignatureStatus| {
            s.hashed_nodes.contains(&paths.0) && paths.1.iter().any(|h| s.hashed_nodes.contains(h))
        };
        let mut conf_total = 0;
        let mut conf_ok = 0;
        let mut conf_missing = None;
        for (key, kind, key_name) in &required {
            match kind {
                Required::Image => {
                    if !image_sigs.iter().any(|s| s.verified_by.contains(key)) {
                        return Err(invalid(&format!(
                            "{name}: no valid image signature by required key {key_name:?}"
                        )));
                    }
                }
                Required::Conf => {
                    conf_total += 1;
                    if conf_sigs
                        .iter()
                        .any(|s| s.verified_by.contains(key) && covers(s))
                    {
                        conf_ok += 1;
                    } else {
                        conf_missing = Some(key_name.clone());
                    }
                }
            }
        }
        let enough = match self.opts.required_mode {
            RequiredMode::All => conf_ok == conf_total,
            RequiredMode::Any => conf_ok > 0 || conf_total == 0,
        };
        if !enough {
            return Err(invalid(&format!(
                "{name}: not covered by a valid configuration signature of required key {:?}",
                conf_missing.unwrap_or_default()
            )));
        }
        Ok(())
    }

    /// Decrypt a FIT payload in place.
    fn decrypt(&self, container: usize, image: usize, data: &mut Vec<u8>) -> Result<()> {
        let Some(Container::Fit(fit)) = self.containers.get(container) else {
            return Ok(());
        };
        let Some(img) = fit.images.get(image) else {
            return Ok(());
        };
        let Some(cipher) = &img.cipher else {
            return Ok(());
        };
        let name = &img.name;
        let key_len = match cipher.algo.as_str() {
            "aes128" => 16,
            "aes192" => 24,
            "aes256" => 32,
            other => {
                return Err(Error::Unsupported(format!(
                    "uboot: {name}: unknown cipher {other:?}"
                )));
            }
        };
        let hint = cipher.key_name_hint.as_deref().unwrap_or_default();
        let iv_hint = cipher.iv_name_hint.as_deref();
        let key = self
            .opts
            .cipher_keys
            .iter()
            .find(|k| k.key.len() == key_len && k.matches(&cipher.algo, hint, iv_hint))
            .ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "uboot: {name} is encrypted with {} key {hint:?}; supply it in \
                     Options::cipher_keys",
                    cipher.algo
                ))
            })?;
        let iv = cipher
            .iv
            .as_deref()
            .or_else(|| match (iv_hint, &key.iv_name) {
                (Some(want), Some(have)) if want != have => None,
                _ => key.iv.as_deref(),
            })
            .and_then(|iv| <&[u8; 16]>::try_from(iv).ok())
            .ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "uboot: {name}: no 16-byte IV {:?} supplied for the cipher",
                    iv_hint.unwrap_or_default()
                ))
            })?;
        fn cbc<C: BlockCipher>(cipher: C, iv: &[u8; 16], data: &mut [u8]) -> Result<()> {
            Cbc::new(cipher, iv)
                .decrypt(data)
                .map_err(|_| invalid("ciphertext is not a whole number of blocks"))
        }
        match key.key.as_slice() {
            k if k.len() == 16 => {
                let k = <&[u8; 16]>::try_from(k).map_err(|_| invalid("bad key"))?;
                cbc(Aes128::new(k), iv, data)?;
            }
            k if k.len() == 24 => {
                let k = <&[u8; 24]>::try_from(k).map_err(|_| invalid("bad key"))?;
                cbc(Aes192::new(k), iv, data)?;
            }
            k => {
                let k = <&[u8; 32]>::try_from(k).map_err(|_| invalid("bad key"))?;
                cbc(Aes256::new(k), iv, data)?;
            }
        }
        let plain = match img.unciphered_size {
            Some(n) => usize::try_from(n)
                .ok()
                .filter(|&n| n <= data.len())
                .ok_or_else(|| invalid("data-size-unciphered exceeds the ciphertext"))?,
            // Without the recorded size, strip PKCS#7 padding.
            None => match data.last() {
                Some(&pad)
                    if (1..=16).contains(&pad)
                        && data.len() >= usize::from(pad)
                        && data.iter().rev().take(usize::from(pad)).all(|&b| b == pad) =>
                {
                    data.len() - usize::from(pad)
                }
                _ => return Err(invalid("bad cipher padding (wrong key?)")),
            },
        };
        data.truncate(plain);
        Ok(())
    }

    /// Produce the decoded view of member `idx`, verifying it first unless
    /// the image was opened leniently.
    fn decode(&mut self, dev: &mut dyn BlockDevice, idx: usize) -> Result<Decoded> {
        let member = self
            .members
            .get(idx)
            .ok_or_else(|| invalid("no such component"))?;
        let extent = self.stored(idx)?;
        let comp = member
            .compression
            .clone()
            .map_err(|name| Error::Unsupported(format!("uboot: unknown compression {name:?}")));
        let (container, image, ciphered) = (member.container, member.index, member.ciphered);
        let strict = !self.opts.lenient;
        if !ciphered && matches!(comp, Ok(Compression::None)) {
            if strict {
                self.check(dev, idx, None)?;
            }
            return Ok(Decoded::Stored(extent));
        }
        if let Some(hit) = self.cache.get(idx).and_then(|c| c.clone()) {
            return Ok(Decoded::Mem(hit));
        }
        let mut data = read_extent(dev, extent)?;
        if strict {
            self.check(dev, idx, Some(&data))?;
        }
        if ciphered {
            self.decrypt(container, image, &mut data)?;
        }
        let comp = comp?;
        if comp != Compression::None {
            let max = usize::try_from(self.opts.max_decoded_size).unwrap_or(usize::MAX);
            data = codec::decompress(comp, &data, max)?;
        }
        let data = Arc::new(data);
        // Keep decoded payloads up to a budget; past it, start over.
        if self.cache_bytes.saturating_add(data.len()) > CACHE_BYTES {
            self.cache.iter_mut().for_each(|c| *c = None);
            self.cache_bytes = 0;
        }
        if data.len() <= CACHE_BYTES
            && let Some(slot) = self.cache.get_mut(idx)
        {
            self.cache_bytes += data.len();
            *slot = Some(data.clone());
        }
        Ok(Decoded::Mem(data))
    }

    fn decoded_size(&mut self, dev: &mut dyn BlockDevice, idx: usize) -> Result<u64> {
        if let Some(size) = self.sizes.get(idx).copied().flatten() {
            return Ok(size);
        }
        let size = self.decode(dev, idx)?.len();
        if let Some(slot) = self.sizes.get_mut(idx) {
            *slot = Some(size);
        }
        Ok(size)
    }

    fn attrs(&self, idx: Option<usize>, size: u64) -> FileAttrs {
        let (kind, mode, nlink, inode, mtime) = match idx {
            None => (
                EntryKind::Dir,
                0o555,
                2,
                1,
                (0..self.members.len())
                    .map(|i| self.mtime(i))
                    .max()
                    .unwrap_or(0),
            ),
            Some(i) => (EntryKind::Regular, 0o444, 1, i as u32 + 2, self.mtime(i)),
        };
        FileAttrs {
            kind,
            mode,
            uid: 0,
            gid: 0,
            size,
            blocks: size.div_ceil(512),
            nlink,
            atime: mtime,
            mtime,
            ctime: mtime,
            rdev: 0,
            inode,
        }
    }

    /// Resolve a path: the root or one of its files. Sizing a file decodes
    /// it, so a component that fails verification or decoding is an error.
    fn lookup(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let attrs = match self.index_of(path)? {
            None => self.attrs(None, 0),
            Some(idx) => {
                let size = self.decoded_size(dev, idx)?;
                self.attrs(Some(idx), size)
            }
        };
        Ok(Node { attrs })
    }

    /// List the root directory. A component that cannot be decoded is
    /// still listed, with size 0; opening it reports the reason.
    pub fn list_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        if self.index_of(path)?.is_some() {
            return Err(Error::InvalidArgument("uboot: not a directory".into()));
        }
        let mut entries = Vec::with_capacity(self.members.len());
        for idx in 0..self.members.len() {
            let size = self.decoded_size(dev, idx).unwrap_or(0);
            if let Some(m) = self.members.get(idx) {
                entries.push(DirEntry {
                    name: m.name.clone(),
                    inode: idx as u32 + 2,
                    kind: EntryKind::Regular,
                    size,
                });
            }
        }
        Ok(entries)
    }

    /// Open the decoded view of a root file as a seekable reader.
    pub fn open_file_reader<'a>(
        &mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let idx = self.member_index(path)?;
        let decoded = self.decode(dev, idx)?;
        let len = decoded.len();
        if let Some(slot) = self.sizes.get_mut(idx) {
            *slot = Some(len);
        }
        Ok(FileReader {
            dev,
            src: match decoded {
                Decoded::Stored(e) => Source::Dev(e.offset),
                Decoded::Mem(m) => Source::Mem(m),
            },
            len,
            pos: 0,
        })
    }

    /// The format has no symbolic links.
    pub fn read_symlink(&mut self, _: &mut dyn BlockDevice, path: &str) -> Result<String> {
        self.index_of(path)?;
        Err(Error::InvalidArgument(
            "uboot: expected a symbolic link".into(),
        ))
    }

    fn stats(&self) -> crate::fs::StatFs {
        crate::fs::StatFs {
            block_size: 512,
            blocks: self.total.div_ceil(512),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: self.members.len() as u64 + 1,
            inodes_free: 0,
            name_max: 255,
        }
    }
}

/// Length of the `00`/`ff` padding at `pos` when another container follows
/// it, else 0.
fn padding_after(dev: &mut dyn BlockDevice, pos: u64, total: u64) -> Result<u64> {
    let mut skipped = 0u64;
    let mut buf = [0u8; 4096];
    while skipped < MAX_GAP {
        let n = (total - pos - skipped).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        let chunk = buf.get_mut(..n).unwrap_or_default();
        dev.read_at(pos + skipped, chunk)?;
        match chunk.iter().position(|&b| b != 0 && b != 0xff) {
            Some(i) => {
                skipped += i as u64;
                let mut magic = [0u8; 4];
                if total - pos - skipped < 4 {
                    return Ok(0);
                }
                dev.read_at(pos + skipped, &mut magic)?;
                return Ok(match u32::from_be_bytes(magic) {
                    LEGACY_MAGIC | fdt::MAGIC => skipped,
                    _ => 0,
                });
            }
            None => skipped += n as u64,
        }
    }
    Ok(0)
}

enum Source {
    /// Device offset of the first byte.
    Dev(u64),
    Mem(Arc<Vec<u8>>),
}

/// Seekable reader over one component, decoded or raw.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    src: Source,
    len: u64,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.len.saturating_sub(self.pos).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        let dst = buf.get_mut(..n).unwrap_or_default();
        match &self.src {
            // The extent was checked against the device size at open.
            Source::Dev(start) => self
                .dev
                .read_at(start + self.pos, dst)
                .map_err(io::Error::other)?,
            Source::Mem(data) => {
                let at = self.pos as usize;
                let src = data
                    .get(at..at + n)
                    .ok_or_else(|| io::Error::other("uboot: read past the component"))?;
                dst.copy_from_slice(src);
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.len) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "uboot: invalid file offset")
        })?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_ccitt_is_xmodem() {
        // CRC-16/XMODEM check value from the CRC catalogue.
        assert_eq!(crc16_ccitt(0, b"123456789"), 0x31c3);
        assert_eq!(crc16_ccitt(crc16_ccitt(0, b"1234"), b"56789"), 0x31c3);
    }

    #[test]
    fn member_names_are_safe() {
        assert_eq!(safe_name("kernel"), "kernel");
        assert_eq!(safe_name("a/b"), "a_b");
        assert_eq!(safe_name(""), "image");
        assert_eq!(safe_name(".."), "__");
    }
}
