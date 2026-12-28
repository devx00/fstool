//! The general read-only LUKS opener.
//!
//! [`super::LuksBackend`] reads *and writes* the plain case — one crypt
//! segment, header in front of it. [`LuksReader`] reads everything
//! cryptsetup can leave on a disk:
//!
//! - **Detached headers** — the header on one device, the payload on
//!   another ([`OpenOptions::header_device`]).
//! - **Several segments** — a LUKS2 volume part-way through an online
//!   re-encryption is two crypt segments under two volume keys (or a
//!   crypt and a plaintext `linear` one while encrypting or decrypting
//!   in place). The device is the segments concatenated in id order, each
//!   numbering its IV sectors from its own `iv_tweak`. Every key needed
//!   is recovered from the same credential.
//! - **Integrity** — a LUKS2 `--integrity` volume: a dm-integrity tag
//!   store ([`super::integrity`]) under an authenticated cipher
//!   ([`super::aead`]). Every sector read is verified; a failed tag is an
//!   error, as it is an I/O error under the kernel.
//! - **Unlock** by passphrase, key file or raw volume key, several of
//!   them at once if need be.
//!
//! ## What is refused
//!
//! - A re-encryption whose *hot zone* was interrupted (a segment flagged
//!   `in-reencryption`): that stretch is half old key, half new, and
//!   only cryptsetup's recovery (which rewrites it from the checksum or
//!   journal area) can settle it.
//! - Requirements other than online re-encryption (`offline-reencrypt`,
//!   hardware OPAL, inline hardware tags).
//! - dm-integrity with an encrypted or MAC-protected journal, which
//!   LUKS2 has no way to record keys for.
//!
//! ## Keyslot priority
//!
//! LUKS2 slots are tried `prefer` first, then normal, then `ignore`.
//! cryptsetup skips `ignore` slots unless one is named; trying them last
//! opens a superset of what it opens. [`OpenOptions::keyslot`] restricts
//! the search to one slot.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::aead::AeadCipher;
use super::crypt::{CipherSpec, SectorCipher};
use super::integrity::Integrity;
use super::{Header, MasterKey, Version, v1, v2};
use crate::Result;
use crate::block::BlockDevice;

/// Largest key file read when no size is given — cryptsetup's own limit.
pub const MAX_KEY_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Default cap on the Argon2 memory a keyslot may ask for, in KiB
/// (1 GiB — the most `cryptsetup luksFormat` picks on its own).
pub const DEFAULT_MAX_KDF_MEMORY_KIB: u32 = 1024 * 1024;

/// Cap on how much ciphertext one read pass buffers.
const CHUNK_BYTES: u64 = 1 << 20;

enum Credential {
    /// A passphrase, or the bytes of a key file — LUKS does not
    /// distinguish them.
    Passphrase(MasterKey),
    VolumeKey(MasterKey),
}

/// What to open a LUKS volume with. See [`open_with`].
pub struct OpenOptions {
    credentials: Vec<Credential>,
    header: Option<Box<dyn BlockDevice>>,
    keyslot: Option<u32>,
    max_kdf_memory_kib: u32,
    max_kdf_iterations: u32,
    max_kdf_time_cost: u32,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for OpenOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenOptions")
            .field("credentials", &self.credentials.len())
            .field("detached_header", &self.header.is_some())
            .field("keyslot", &self.keyslot)
            .field("max_kdf_memory_kib", &self.max_kdf_memory_kib)
            .finish()
    }
}

impl OpenOptions {
    pub fn new() -> Self {
        Self {
            credentials: Vec::new(),
            header: None,
            keyslot: None,
            max_kdf_memory_kib: DEFAULT_MAX_KDF_MEMORY_KIB,
            max_kdf_iterations: super::DEFAULT_MAX_KDF_ITERATIONS,
            max_kdf_time_cost: super::DEFAULT_MAX_KDF_TIME_COST,
        }
    }

    /// Try this passphrase (any bytes). May be called several times; each
    /// is tried in turn.
    pub fn passphrase(mut self, passphrase: impl AsRef<[u8]>) -> Self {
        self.credentials.push(Credential::Passphrase(MasterKey::new(
            passphrase.as_ref().to_vec(),
        )));
        self
    }

    /// Try the contents of a key file as the passphrase, as
    /// `cryptsetup --key-file F --keyfile-offset O --keyfile-size S`
    /// does: the bytes are used verbatim (no newline is stripped). With
    /// `size` the file must hold that many bytes past `offset`; without,
    /// everything to the end of the file is used, up to
    /// [`MAX_KEY_FILE_BYTES`].
    pub fn key_file(self, path: impl AsRef<Path>, offset: u64, size: Option<u64>) -> Result<Self> {
        let mut f = std::fs::File::open(path)?;
        f.seek(SeekFrom::Start(offset))?;
        let limit = size.unwrap_or(MAX_KEY_FILE_BYTES + 1);
        if limit > MAX_KEY_FILE_BYTES + 1 {
            return Err(crate::Error::InvalidArgument(format!(
                "luks: key file size {limit} is over the {MAX_KEY_FILE_BYTES}-byte limit"
            )));
        }
        let mut data = Vec::new();
        f.take(limit).read_to_end(&mut data)?;
        let r = Self::check_key_file(data.len() as u64, size);
        if let Err(e) = r {
            data.fill(0);
            return Err(e);
        }
        Ok(self.push_passphrase(data))
    }

    /// [`key_file`](Self::key_file) for a key file already in memory.
    pub fn key_file_bytes(self, file: &[u8], offset: u64, size: Option<u64>) -> Result<Self> {
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|o| file.get(o..))
            .unwrap_or(&[]);
        let take = match size {
            Some(s) => (s.min(rest.len() as u64)) as usize,
            None => rest.len(),
        };
        Self::check_key_file(take as u64, size)?;
        Ok(self.push_passphrase(rest[..take].to_vec()))
    }

    fn check_key_file(got: u64, size: Option<u64>) -> Result<()> {
        match size {
            Some(want) if got < want => Err(crate::Error::InvalidArgument(format!(
                "luks: key file holds {got} bytes past the offset, {want} were asked for"
            ))),
            None if got > MAX_KEY_FILE_BYTES => Err(crate::Error::InvalidArgument(format!(
                "luks: key file is over the {MAX_KEY_FILE_BYTES}-byte limit; give a size"
            ))),
            _ if got == 0 => Err(crate::Error::InvalidArgument(
                "luks: key file is empty past the offset".into(),
            )),
            _ => Ok(()),
        }
    }

    fn push_passphrase(mut self, data: Vec<u8>) -> Self {
        self.credentials
            .push(Credential::Passphrase(MasterKey::new(data)));
        self
    }

    /// Unlock with a raw volume (master) key instead of a keyslot. It is
    /// still checked against the header's digest. A volume mid
    /// re-encryption has two; give both.
    pub fn volume_key(mut self, key: impl AsRef<[u8]>) -> Self {
        self.credentials
            .push(Credential::VolumeKey(MasterKey::new(key.as_ref().to_vec())));
        self
    }

    /// The LUKS header lives on `header`, not at the front of the data
    /// device (`cryptsetup --header`).
    pub fn header_device(mut self, header: Box<dyn BlockDevice>) -> Self {
        self.header = Some(header);
        self
    }

    /// Try only this keyslot.
    pub fn keyslot(mut self, slot: u32) -> Self {
        self.keyslot = Some(slot);
        self
    }

    /// Refuse keyslots whose Argon2 asks for more than this much memory
    /// (default [`DEFAULT_MAX_KDF_MEMORY_KIB`]; the format allows 4 GiB).
    /// The value comes out of an untrusted header and is allocated in
    /// full.
    pub fn max_kdf_memory_kib(mut self, kib: u32) -> Self {
        self.max_kdf_memory_kib = kib.min(v2::MAX_ARGON2_MEMORY_KIB);
        self
    }

    /// Refuse a header that asks for more PBKDF2 iterations than this
    /// anywhere (default [`super::DEFAULT_MAX_KDF_ITERATIONS`]). The
    /// count is untrusted and is otherwise run in full.
    pub fn max_kdf_iterations(mut self, iterations: u32) -> Self {
        self.max_kdf_iterations = iterations;
        self
    }

    /// Refuse a header that asks for a higher Argon2 time cost than this
    /// anywhere (default [`super::DEFAULT_MAX_KDF_TIME_COST`]).
    pub fn max_kdf_time_cost(mut self, time: u32) -> Self {
        self.max_kdf_time_cost = time;
        self
    }
}

/// How one stretch of the plaintext device is stored.
enum Map {
    /// Plaintext on the data device (a `linear` segment).
    Linear { offset: u64 },
    Crypt {
        /// Byte offset of the segment on the data device.
        offset: u64,
        cipher: SectorCipher,
        /// IV sector (512-byte units) of the segment's first sector.
        iv_base: u64,
    },
    Aead {
        integrity: Integrity,
        cipher: AeadCipher,
    },
}

struct Extent {
    /// First plaintext byte.
    start: u64,
    len: u64,
    map: Map,
}

/// One segment of an opened volume, for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentInfo {
    /// Offset of the segment in the plaintext device.
    pub start: u64,
    /// Length in bytes.
    pub len: u64,
    /// dm-crypt cipher string; `None` for a plaintext segment.
    pub cipher: Option<String>,
    /// LUKS2 integrity type (`"aead"`, `"hmac(sha256)"`, …), if any.
    pub integrity: Option<String>,
    /// Encryption sector size (512 for plaintext).
    pub sector_size: u32,
}

/// An unlocked LUKS volume, read-only. Offset 0 is the first byte of the
/// decrypted payload.
pub struct LuksReader {
    dev: Box<dyn BlockDevice>,
    header: Header,
    extents: Vec<Extent>,
    info: Vec<SegmentInfo>,
    /// The volume keys in use, in segment order, without repeats.
    keys: Vec<MasterKey>,
    size: u64,
    block_size: u32,
    cursor: u64,
    scratch: Vec<u8>,
    tags: Vec<u8>,
}

impl std::fmt::Debug for LuksReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LuksReader")
            .field("version", &self.header.version())
            .field("uuid", &self.header.uuid())
            .field("size", &self.size)
            .field("segments", &self.info)
            .finish()
    }
}

/// Open the LUKS volume on `dev` (or, with
/// [`OpenOptions::header_device`], the volume whose payload is on `dev`)
/// for reading.
///
/// Errors: [`crate::Error::InvalidArgument`] when no credential opens the
/// volume, [`crate::Error::Unsupported`] for the states listed in the
/// module documentation, [`crate::Error::InvalidImage`] for a header that
/// does not hold together.
pub fn open_with<D: BlockDevice + 'static>(dev: D, opts: OpenOptions) -> Result<LuksReader> {
    LuksReader::open(Box::new(dev), opts)
}

fn invalid(msg: impl Into<String>) -> crate::Error {
    crate::Error::InvalidImage(msg.into())
}

fn unsupported(msg: impl Into<String>) -> crate::Error {
    crate::Error::Unsupported(msg.into())
}

/// Read `len` bytes of keyslot material at `offset`, checking the range
/// against the device before buffering it.
fn read_material(dev: &mut dyn BlockDevice, offset: u64, len: u64) -> Result<Vec<u8>> {
    if len > v2::MAX_AF_MATERIAL_BYTES
        || offset
            .checked_add(len)
            .is_none_or(|end| end > dev.total_size())
    {
        return Err(invalid(format!(
            "luks: keyslot material at {offset}+{len} is outside the header device"
        )));
    }
    let mut material = vec![0u8; len as usize];
    dev.read_at(offset, &mut material)?;
    Ok(material)
}

impl LuksReader {
    /// See [`open_with`].
    pub fn open(mut dev: Box<dyn BlockDevice>, mut opts: OpenOptions) -> Result<Self> {
        if opts.credentials.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "luks: no passphrase, key file or volume key given".into(),
            ));
        }
        let mut header_dev = opts.header.take();
        let detached = header_dev.is_some();
        let version = {
            let hdr: &mut dyn BlockDevice = match &mut header_dev {
                Some(h) => h.as_mut(),
                None => dev.as_mut(),
            };
            super::probe(hdr).ok_or_else(|| invalid("luks: bad magic (not a LUKS header)"))?
        };
        let hdr: &mut dyn BlockDevice = match &mut header_dev {
            Some(h) => h.as_mut(),
            None => dev.as_mut(),
        };
        let (header, plan) = match version {
            Version::V1 => Self::unlock_v1(hdr, &opts, detached)?,
            Version::V2 => Self::unlock_v2(hdr, &opts)?,
        };
        drop(header_dev);
        Self::assemble(dev, header, plan)
    }

    fn unlock_v1(
        hdr: &mut dyn BlockDevice,
        opts: &OpenOptions,
        detached: bool,
    ) -> Result<(Header, Vec<Planned>)> {
        let mut raw = vec![0u8; v1::PHDR_BYTES];
        hdr.read_at(0, &mut raw)?;
        let h = v1::Header::decode(&raw)?;
        if h.payload_offset == 0 && !detached {
            return Err(crate::Error::InvalidArgument(
                "luks1: this is a detached header (payload offset 0); give the data device \
                 and pass the header with `OpenOptions::header_device`"
                    .into(),
            ));
        }
        super::check_v1_kdf_cost(&h, opts.max_kdf_iterations)?;
        // Parse the cipher first: an unusable spec should say so rather
        // than surface as "wrong passphrase".
        h.cipher_spec()?;

        let mut found: Option<MasterKey> = None;
        'search: for cred in &opts.credentials {
            match cred {
                Credential::VolumeKey(key) => {
                    if key.len() == h.key_bytes as usize && h.verify_master_key(key.as_bytes())? {
                        found = Some(key.clone());
                        break 'search;
                    }
                }
                Credential::Passphrase(pass) => {
                    for i in 0..v1::NUM_KEYS {
                        if !h.slots[i].is_enabled() || opts.keyslot.is_some_and(|k| k as usize != i)
                        {
                            continue;
                        }
                        let (off, len) = h.slot_material_extent(i);
                        // A slot whose material is gone (truncated image)
                        // does not stop the others being tried.
                        let Ok(mut material) = read_material(hdr, off, len) else {
                            continue;
                        };
                        let got = h.unlock_slot(i, pass.as_bytes(), &mut material);
                        material.fill(0);
                        if let Some(mk) = got? {
                            found = Some(MasterKey::new(mk));
                            break 'search;
                        }
                    }
                }
            }
        }
        let key = found.ok_or_else(|| {
            crate::Error::InvalidArgument(
                "luks1: no keyslot accepted the passphrase or key given".into(),
            )
        })?;
        let plan = vec![Planned {
            kind: "crypt".into(),
            offset: h.payload_offset_bytes(),
            size: None,
            iv_tweak: 0,
            encryption: h.cipher_spec_string(),
            sector_size: 512,
            integrity: None,
            key: Some(key),
        }];
        Ok((Header::V1(Box::new(h)), plan))
    }

    fn unlock_v2(hdr: &mut dyn BlockDevice, opts: &OpenOptions) -> Result<(Header, Vec<Planned>)> {
        let (bin, meta) = v2::load(hdr)?;
        super::check_v2_kdf_cost(&meta, opts.max_kdf_iterations, opts.max_kdf_time_cost)?;

        for req in meta.requirements() {
            match req.as_str() {
                // Handled below: the segments say what is where.
                "online-reencrypt" | "online-reencrypt-v2" | "online-reencrypt-v3" => {}
                "offline-reencrypt" => {
                    return Err(unsupported(
                        "luks2: an offline re-encryption (legacy `cryptsetup-reencrypt`) is in \
                         progress; the header does not say how far it got",
                    ));
                }
                "opal" => {
                    return Err(unsupported(
                        "luks2: the data is encrypted by the drive itself (OPAL); an image of \
                         it cannot be decrypted without the drive",
                    ));
                }
                other => {
                    return Err(unsupported(format!(
                        "luks2: volume requires `{other}`, which is not implemented"
                    )));
                }
            }
        }

        let active = meta.active_segments();
        if active.is_empty() {
            return Err(invalid("luks2: metadata has no data segment"));
        }
        for (id, seg) in &active {
            if seg.flags.iter().any(|f| f == "in-reencryption") {
                return Err(unsupported(format!(
                    "luks2: re-encryption was interrupted inside its hot zone (segment {id}); \
                     run `cryptsetup repair` / `cryptsetup reencrypt --resume-only` to recover \
                     it first"
                )));
            }
            match seg.kind.as_str() {
                "crypt" | "linear" => {}
                other => {
                    return Err(unsupported(format!(
                        "luks2: segment type `{other}` is not implemented"
                    )));
                }
            }
        }

        // Which digest (and so which volume key) each crypt segment needs.
        let digest_ids: Vec<&str> = {
            let mut ids: Vec<&String> = meta.digests.keys().collect();
            ids.sort_by_key(|id| (id.parse::<u64>().unwrap_or(u64::MAX), id.as_str()));
            ids.into_iter().map(String::as_str).collect()
        };
        let mut keys: BTreeMap<&str, MasterKey> = BTreeMap::new();
        let mut plan = Vec::with_capacity(active.len());
        for (id, seg) in &active {
            let mut key = None;
            if seg.kind == "crypt" {
                let digest_id = digest_ids
                    .iter()
                    .copied()
                    .find(|d| meta.digests[*d].segments.iter().any(|s| s == id))
                    .ok_or_else(|| invalid(format!("luks2: no digest covers segment {id}")))?;
                if !keys.contains_key(digest_id) {
                    let k = Self::find_v2_key(hdr, &meta, digest_id, opts)?;
                    keys.insert(digest_id, k);
                }
                key = keys.get(digest_id).cloned();
            }
            plan.push(Planned {
                kind: seg.kind.clone(),
                offset: seg.offset,
                size: seg.size_bytes()?,
                iv_tweak: seg.iv_tweak,
                encryption: seg.encryption.clone(),
                sector_size: seg.sector_size,
                integrity: seg.integrity.clone(),
                key,
            });
        }
        if keys.is_empty() {
            // Nothing active is encrypted (an in-place encryption that
            // has not converted anything yet, or a finished decryption).
            // The credential still has to be right: check it against a
            // digest that vouches for some segment.
            let mut last = None;
            let mut ok = false;
            for id in digest_ids
                .iter()
                .filter(|d| !meta.digests[**d].segments.is_empty())
            {
                match Self::find_v2_key(hdr, &meta, id, opts) {
                    Ok(_) => {
                        ok = true;
                        break;
                    }
                    Err(e) => last = Some(e),
                }
            }
            if !ok && let Some(e) = last {
                return Err(e);
            }
        }
        drop(keys);
        Ok((
            Header::V2 {
                bin: Box::new(bin),
                meta: Box::new(meta),
            },
            plan,
        ))
    }

    /// Recover the volume key digest `digest_id` vouches for.
    fn find_v2_key(
        hdr: &mut dyn BlockDevice,
        meta: &v2::Metadata,
        digest_id: &str,
        opts: &OpenOptions,
    ) -> Result<MasterKey> {
        let digest = &meta.digests[digest_id];

        // Slots of this digest, best priority first.
        let mut slots: Vec<(i64, u64, &str, &v2::KeySlot)> = digest
            .keyslots
            .iter()
            .filter_map(|id| meta.keyslots.get_key_value(id))
            .filter(|(_, s)| s.kind == "luks2")
            .filter_map(|(id, s)| {
                let n = id.parse::<u64>().ok()?;
                if opts.keyslot.is_some_and(|k| k as u64 != n) {
                    return None;
                }
                Some((-s.priority.unwrap_or(1), n, id.as_str(), s))
            })
            .collect();
        slots.sort_by_key(|&(p, n, _, _)| (p, n));

        let mut skipped: Option<crate::Error> = None;
        for cred in &opts.credentials {
            match cred {
                Credential::VolumeKey(key) => {
                    if digest.matches(key.as_bytes())? {
                        return Ok(key.clone());
                    }
                }
                Credential::Passphrase(pass) => {
                    for &(_, _, id, slot) in &slots {
                        if let v2::Kdf::Argon2i { memory, .. } | v2::Kdf::Argon2id { memory, .. } =
                            &slot.kdf
                            && *memory > opts.max_kdf_memory_kib
                        {
                            skipped.get_or_insert_with(|| {
                                unsupported(format!(
                                    "luks2: keyslot {id} asks for {memory} KiB of Argon2 \
                                     memory, over the {} KiB limit \
                                     (`OpenOptions::max_kdf_memory_kib`)",
                                    opts.max_kdf_memory_kib
                                ))
                            });
                            continue;
                        }
                        // A slot that is damaged or that this code cannot
                        // drive must not stop the others being tried.
                        let Ok((off, len)) = slot.material_extent() else {
                            continue;
                        };
                        let Ok(mut material) = read_material(hdr, off, len) else {
                            continue;
                        };
                        let candidate = slot.unwrap_master_key(pass.as_bytes(), &mut material);
                        material.fill(0);
                        match candidate {
                            Ok(k) => {
                                let k = MasterKey::new(k);
                                if digest.matches(k.as_bytes())? {
                                    return Ok(k);
                                }
                            }
                            Err(e @ crate::Error::Unsupported(_)) => {
                                skipped.get_or_insert(e);
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        }
        Err(skipped.unwrap_or_else(|| {
            crate::Error::InvalidArgument(format!(
                "luks2: no keyslot accepted the passphrase or key given (volume key of \
                 digest {digest_id})"
            ))
        }))
    }

    /// Turn the planned segments into extents over `dev`.
    fn assemble(mut dev: Box<dyn BlockDevice>, header: Header, plan: Vec<Planned>) -> Result<Self> {
        let dev_size = dev.total_size();
        // cryptsetup sizes the mapped device as the data device minus
        // the lowest segment offset; a `dynamic` last segment takes what
        // the segments before it leave of that.
        let data_offset = plan.iter().map(|p| p.offset).min().unwrap_or(0);
        let total = dev_size.checked_sub(data_offset).ok_or_else(|| {
            invalid(format!(
                "luks: payload starts at {data_offset} but the data device is {dev_size} bytes"
            ))
        })?;
        let multi = plan.len() > 1;
        let count = plan.len();

        let mut keys: Vec<MasterKey> = Vec::new();
        for k in plan.iter().filter_map(|p| p.key.as_ref()) {
            if !keys.iter().any(|have| have.as_bytes() == k.as_bytes()) {
                keys.push(k.clone());
            }
        }
        let mut extents = Vec::with_capacity(count);
        let mut info = Vec::with_capacity(count);
        let mut start = 0u64;
        let mut block_size = 512u32;
        for (i, p) in plan.into_iter().enumerate() {
            let avail = dev_size.checked_sub(p.offset).ok_or_else(|| {
                invalid(format!(
                    "luks: segment {i} starts at {} but the data device is {dev_size} bytes",
                    p.offset
                ))
            })?;
            let mut len = match p.size {
                Some(s) => s,
                None if i + 1 == count => total.saturating_sub(start),
                None => {
                    return Err(invalid(format!(
                        "luks2: segment {i} has a dynamic size but is not the last"
                    )));
                }
            };
            if len > avail {
                if p.size.is_some() {
                    return Err(invalid(format!(
                        "luks2: segment {i} declares {len} bytes but only {avail} are on the \
                         device"
                    )));
                }
                len = avail;
            }

            let (map, sector_size, cipher, integrity) = if p.kind == "linear" {
                (Map::Linear { offset: p.offset }, 512, None, None)
            } else {
                let key = p
                    .key
                    .as_ref()
                    .ok_or_else(|| invalid(format!("luks: segment {i} has no key")))?;
                if !(512..=4096).contains(&p.sector_size) || !p.sector_size.is_power_of_two() {
                    return Err(invalid(format!(
                        "luks2: segment sector_size {} is not a power of two in 512..=4096",
                        p.sector_size
                    )));
                }
                block_size = block_size.max(p.sector_size);
                match &p.integrity {
                    Some(integ) => {
                        let kind = integ.get("type").and_then(|t| t.as_str()).ok_or_else(|| {
                            invalid("luks2: segment integrity object has no type")
                        })?;
                        for field in ["journal_encryption", "journal_integrity"] {
                            let v = integ.get(field).and_then(|t| t.as_str()).unwrap_or("none");
                            if v != "none" {
                                return Err(unsupported(format!(
                                    "luks2: dm-integrity {field} `{v}` needs a key the header \
                                     does not hold"
                                )));
                            }
                        }
                        let mac_key = integ
                            .get("key_size")
                            .and_then(|k| k.as_u64())
                            .and_then(|k| usize::try_from(k).ok());
                        let cipher = AeadCipher::new(
                            &p.encryption,
                            kind,
                            mac_key,
                            key.as_bytes(),
                            p.sector_size,
                        )?;
                        let integrity = Integrity::open(dev.as_mut(), p.offset)?;
                        if integrity.tag_size() != cipher.tag_bytes() {
                            return Err(invalid(format!(
                                "luks2: dm-integrity stores {}-byte tags but `{}` with `{kind}` \
                                 needs {}",
                                integrity.tag_size(),
                                p.encryption,
                                cipher.tag_bytes()
                            )));
                        }
                        if integrity.block_bytes() != p.sector_size as u64 {
                            return Err(invalid(format!(
                                "luks2: dm-integrity blocks are {} bytes but the segment's \
                                 sectors are {}",
                                integrity.block_bytes(),
                                p.sector_size
                            )));
                        }
                        // The integrity superblock, not the device size,
                        // says how much data there is.
                        let provided = integrity.provided_sectors().saturating_mul(512);
                        len = match p.size {
                            Some(s) => s.min(provided),
                            None => provided,
                        };
                        (
                            Map::Aead { integrity, cipher },
                            p.sector_size,
                            Some(p.encryption.clone()),
                            Some(kind.to_owned()),
                        )
                    }
                    None => {
                        let spec = CipherSpec::parse(&p.encryption, key.len())?;
                        let cipher = SectorCipher::new(spec, key.as_bytes(), p.sector_size)?;
                        (
                            Map::Crypt {
                                offset: p.offset,
                                cipher,
                                // A lone segment is mapped with an IV
                                // offset of 0 whatever its `iv_tweak`
                                // says; several are mapped each with its
                                // own.
                                iv_base: if multi { p.iv_tweak } else { 0 },
                            },
                            p.sector_size,
                            Some(p.encryption.clone()),
                            None,
                        )
                    }
                }
            };
            // A trailing partial sector is not addressable.
            len = len / sector_size as u64 * sector_size as u64;
            info.push(SegmentInfo {
                start,
                len,
                cipher,
                integrity,
                sector_size,
            });
            extents.push(Extent { start, len, map });
            start = start
                .checked_add(len)
                .ok_or_else(|| invalid("luks: segment sizes overflow"))?;
        }
        Ok(Self {
            dev,
            header,
            extents,
            info,
            keys,
            size: start,
            block_size,
            cursor: 0,
            scratch: Vec::new(),
            tags: Vec::new(),
        })
    }

    /// The decoded header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The segments the volume is made of, in device order.
    pub fn segments_info(&self) -> &[SegmentInfo] {
        &self.info
    }

    /// The volume (master) keys the volume was unlocked with, in segment
    /// order — one, or two part-way through a re-encryption. Handing
    /// them to [`OpenOptions::volume_key`] reopens the volume without
    /// running a KDF.
    pub fn volume_keys(&self) -> &[MasterKey] {
        &self.keys
    }

    /// Blocks whose current contents were found only in a dm-integrity
    /// journal (an image of a device that was not cleanly closed).
    pub fn journaled_blocks(&self) -> usize {
        self.extents
            .iter()
            .map(|e| match &e.map {
                Map::Aead { integrity, .. } => integrity.journaled_blocks(),
                _ => 0,
            })
            .sum()
    }

    /// Give the data device back.
    pub fn into_inner(self) -> Box<dyn BlockDevice> {
        self.dev
    }

    /// Read `buf.len()` bytes at `rel` within extent `idx`.
    fn read_extent(&mut self, idx: usize, mut rel: u64, mut buf: &mut [u8]) -> Result<()> {
        let Self {
            dev,
            extents,
            scratch,
            tags,
            ..
        } = self;
        let dev = dev.as_mut();
        let ext = &extents[idx];
        let (ss, tag_bytes) = match &ext.map {
            Map::Linear { offset } => return dev.read_at(offset + rel, buf),
            Map::Crypt { cipher, .. } => (cipher.sector_size() as u64, 0),
            Map::Aead { cipher, .. } => (cipher.sector_size() as u64, cipher.tag_bytes()),
        };
        while !buf.is_empty() {
            let in_sector = (rel % ss) as usize;
            let first = rel - in_sector as u64;
            // Whole sectors go straight into the caller's buffer; a
            // ragged head or tail goes through one bounced sector.
            let direct = in_sector == 0 && buf.len() as u64 >= ss;
            let span = if direct {
                ((buf.len() as u64).min(CHUNK_BYTES) / ss * ss) as usize
            } else {
                scratch.resize(ss as usize, 0);
                ss as usize
            };
            let (head, rest) = if direct {
                buf.split_at_mut(span)
            } else {
                let n = (ss as usize - in_sector).min(buf.len());
                buf.split_at_mut(n)
            };
            let target: &mut [u8] = if direct { &mut *head } else { &mut scratch[..] };

            match &ext.map {
                Map::Linear { .. } => {}
                Map::Crypt {
                    offset,
                    cipher,
                    iv_base,
                } => {
                    dev.read_at(offset + first, target)?;
                    cipher.decrypt_iv512(iv_base.wrapping_add(first / 512), target)?;
                }
                Map::Aead { integrity, cipher } => {
                    let sectors = span / ss as usize;
                    tags.resize(sectors * tag_bytes, 0);
                    integrity.read(dev, first / 512, target, tags)?;
                    for (i, (sector, tag)) in target
                        .chunks_exact_mut(ss as usize)
                        .zip(tags.chunks_exact(tag_bytes))
                        .enumerate()
                    {
                        let iv_sector = first / 512 + i as u64 * (ss / 512);
                        if !cipher.open_sector(iv_sector, sector, tag) {
                            return Err(invalid(format!(
                                "luks2: integrity check failed for the sector at byte {} of \
                                 the volume (authentication tag mismatch)",
                                ext.start + first + i as u64 * ss
                            )));
                        }
                    }
                }
            }
            if !direct {
                head.copy_from_slice(&scratch[in_sector..in_sector + head.len()]);
            }
            rel += head.len() as u64;
            buf = rest;
        }
        Ok(())
    }
}

/// A segment as the header describes it, with its key.
struct Planned {
    kind: String,
    offset: u64,
    /// `None` for `dynamic`.
    size: Option<u64>,
    iv_tweak: u64,
    encryption: String,
    sector_size: u32,
    integrity: Option<serde_json::Value>,
    key: Option<MasterKey>,
}

impl BlockDevice for LuksReader {
    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn total_size(&self) -> u64 {
        self.size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        let len = buf.len() as u64;
        if offset.checked_add(len).is_none_or(|end| end > self.size) {
            return Err(crate::Error::OutOfBounds {
                offset,
                len,
                size: self.size,
            });
        }
        while !buf.is_empty() {
            // The extent holding `offset`: the last one starting at or
            // before it (zero-length extents never win).
            let idx = self
                .extents
                .partition_point(|e| e.start + e.len <= offset)
                .min(self.extents.len() - 1);
            let ext = &self.extents[idx];
            let rel = offset - ext.start;
            let n = (ext.len - rel).min(buf.len() as u64) as usize;
            let (chunk, rest) = buf.split_at_mut(n);
            self.read_extent(idx, rel, chunk)?;
            offset += n as u64;
            buf = rest;
        }
        Ok(())
    }

    fn write_at(&mut self, _offset: u64, _buf: &[u8]) -> Result<()> {
        Err(crate::Error::Immutable {
            kind: "luks",
            op: "write",
        })
    }

    fn zero_range(&mut self, _offset: u64, _len: u64) -> Result<()> {
        Err(crate::Error::Immutable {
            kind: "luks",
            op: "zero_range",
        })
    }
}

impl Read for LuksReader {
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

impl Seek for LuksReader {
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

impl Write for LuksReader {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only LUKS volume",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
