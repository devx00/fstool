//! RAR (`.rar`) reader.
//!
//! RAR compression is proprietary; **creating archives is forbidden by the
//! RAR licence**, so this is read-only. With the `rar` Cargo feature it
//! reads every generation of the format:
//!
//! * **RAR 1.3/1.4** (`RE~^`) and **RAR 1.5–4.x** (`Rar!\x1a\x07\x00`):
//!   main, file and service headers, large-file fields, Unicode names,
//!   salts, extended times; comments, recovery records and other
//!   sub-blocks are skipped. Decompressors: the RAR 1.5 adaptive coder, the
//!   RAR 2.0 LZ/Huffman coder with its multimedia predictor, and the
//!   RAR 2.9+ coder (LZ/Huffman, PPMd var.H, and the standard filter
//!   programs: x86 E8/E8E9, Itanium, delta, RGB, audio).
//! * **RAR 5 / RAR 7** (`Rar!\x1a\x07\x01\x00`): every filter (delta, E8,
//!   E8E9, ARM), redirections (symlinks, hard links, file copies), Unix
//!   owners, dictionaries up to 64 GiB with memory that grows only with
//!   the data actually decoded.
//! * **Solid archives**: a member that continues its predecessor's
//!   dictionary is decoded through a persistent forward cursor, so a
//!   sequential walk decompresses the chain exactly once; reading an
//!   earlier member rebuilds the cursor from the start of the chain.
//! * **Multi-volume sets**: the later volumes are supplied as extra
//!   devices through [`RarOptions::volumes`].
//! * **Encryption**: the RAR 1.3, 1.5 and 2.0 ciphers, RAR 3.x
//!   AES-128-CBC with its SHA-1 key derivation, RAR 5 AES-256-CBC with
//!   PBKDF2-HMAC-SHA256 and its password check value, and encrypted
//!   headers of both. AES needs the `rar-aes` feature.
//! * **Integrity**: CRC-32 and BLAKE2sp (and the RAR 1.3 16-bit sum) are
//!   verified whenever a member is read from its start to its end.
//!
//! File handles are seekable without buffering the member: a forward
//! seek decodes and discards, a backward seek restarts the decode.
//!
//! Without the `rar` feature this stays a detection-only scaffold.

#![allow(clippy::type_complexity)]

use std::path::Path;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::archive::ArchiveFs;
use crate::fs::{DirEntry, FileAttrs, FileReadHandle, Filesystem, MutationCapability};

#[cfg(feature = "rar")]
#[path = "rar_bits.rs"]
mod rar_bits;
#[cfg(feature = "rar")]
#[path = "rar_crypt.rs"]
mod rar_crypt;
#[cfg(feature = "rar")]
#[path = "rar_filter.rs"]
mod rar_filter;
#[cfg(feature = "rar")]
#[path = "rar_hdr.rs"]
mod rar_hdr;
#[cfg(feature = "rar")]
#[path = "rar_ppmd.rs"]
mod rar_ppmd;
#[cfg(feature = "rar")]
#[path = "rar_unp15.rs"]
mod rar_unp15;
#[cfg(feature = "rar")]
#[path = "rar_unp20.rs"]
mod rar_unp20;
#[cfg(feature = "rar")]
#[path = "rar_unp29.rs"]
mod rar_unp29;
#[cfg(feature = "rar")]
#[path = "rar_unp50.rs"]
mod rar_unp50;

/// Inputs a RAR archive cannot supply itself.
#[derive(Default)]
pub struct RarOptions {
    /// Password for encrypted members and encrypted headers.
    pub password: Option<String>,
    /// The other volumes of a multi-volume set, in order (the device given
    /// to `open_with` is the first volume). RAR 5 volumes carry their
    /// number and are sorted by it.
    pub volumes: Vec<Box<dyn BlockDevice>>,
    /// Upper bound on the memory one decompression dictionary may take.
    /// Dictionaries are allocated as data is decoded, so this only matters
    /// for members larger than the limit packed with a dictionary larger
    /// than the limit. Default 1 GiB.
    pub max_dictionary: Option<u64>,
}

/// Archive-level facts of an opened RAR archive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RarInfo {
    /// Format generation: 1 (RAR 1.3/1.4), 4 (RAR 1.5–4.x) or 5.
    pub format: u8,
    /// The archive is solid.
    pub solid: bool,
    /// The device is one volume of a multi-volume set.
    pub multi_volume: bool,
    /// Volumes are named `name.partN.rar` rather than `.rar`, `.r00`, ….
    pub new_numbering: bool,
    /// File names and other headers are encrypted.
    pub encrypted_headers: bool,
    /// The set is incomplete: a member starts in a volume before the first
    /// supplied one, or continues in a volume after the last.
    pub missing_volumes: bool,
    /// Offset of the archive in the device (non-zero behind a
    /// self-extracting stub).
    pub offset: u64,
}

/// Cheap signature check at offset 0. Archives behind a self-extracting
/// stub are found by [`RarFs::open`], not here.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let mut sig = [0u8; 8];
    let n = dev.total_size().min(8) as usize;
    if n < 7 {
        return Ok(false);
    }
    dev.read_at(0, &mut sig[..n])?;
    let sig = &sig[..n];
    Ok(sig.starts_with(b"Rar!\x1a\x07\x00") || sig.starts_with(b"Rar!\x1a\x07\x01\x00"))
}

/// Name of the volume that follows `name` in a multi-volume set, for
/// callers that locate volumes by file name. `new_numbering` is
/// [`RarInfo::new_numbering`].
pub fn next_volume_name(name: &str, new_numbering: bool) -> Option<String> {
    let (stem, ext) = match name.rfind('.') {
        Some(dot) => (&name[..dot], &name[dot + 1..]),
        None => (name, ""),
    };
    if new_numbering {
        // Increment the last run of digits in the stem, keeping its width.
        let bytes = stem.as_bytes();
        let end = bytes.iter().rposition(|b| b.is_ascii_digit())? + 1;
        let start = bytes[..end]
            .iter()
            .rposition(|b| !b.is_ascii_digit())
            .map_or(0, |p| p + 1);
        let digits = &stem[start..end];
        let next = digits.parse::<u64>().ok()?.checked_add(1)?;
        let dot = if ext.is_empty() { "" } else { "." };
        return Some(format!(
            "{}{:0width$}{}{dot}{ext}",
            &stem[..start],
            next,
            &stem[end..],
            width = digits.len()
        ));
    }
    // Old scheme: .rar, .r00, .r01 … .r99, .s00 …
    let e = ext.as_bytes();
    if e.len() == 3 && e[1].is_ascii_digit() && e[2].is_ascii_digit() {
        let n = (e[1] - b'0') as u32 * 10 + (e[2] - b'0') as u32 + 1;
        let (letter, n) = if n == 100 {
            ((e[0] + 1) as char, 0)
        } else {
            (e[0] as char, n)
        };
        if !letter.is_ascii_alphabetic() {
            return None;
        }
        return Some(format!("{stem}.{letter}{n:02}"));
    }
    let first = ext.chars().next().unwrap_or('r');
    let letter = if first.is_ascii_uppercase() { 'R' } else { 'r' };
    Some(format!("{stem}.{letter}00"))
}

/// RAR filesystem handle.
pub struct RarFs {
    fs: ArchiveFs,
    #[cfg(feature = "rar")]
    st: Box<imp::State>,
}

impl RarFs {
    /// Open a single-volume archive without a password.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, RarOptions::default())
    }

    /// Open with a password.
    pub fn open_with_password(dev: &mut dyn BlockDevice, password: Option<&str>) -> Result<Self> {
        Self::open_with(
            dev,
            RarOptions {
                password: password.map(str::to_owned),
                ..RarOptions::default()
            },
        )
    }

    /// Open with a password and/or the remaining volumes of a set.
    #[cfg(feature = "rar")]
    pub fn open_with(dev: &mut dyn BlockDevice, opts: RarOptions) -> Result<Self> {
        let (index, st) = imp::open(dev, opts)?;
        Ok(Self {
            fs: ArchiveFs::from_index(index),
            st: Box::new(st),
        })
    }

    #[cfg(not(feature = "rar"))]
    pub fn open_with(_dev: &mut dyn BlockDevice, _opts: RarOptions) -> Result<Self> {
        Ok(Self {
            fs: ArchiveFs::scaffold("rar"),
        })
    }

    /// Archive-level facts: format generation, solid, volume naming….
    #[cfg(feature = "rar")]
    pub fn info(&self) -> &RarInfo {
        &self.st.info
    }

    pub fn format(_dev: &mut dyn BlockDevice, _opts: &()) -> Result<Self> {
        Err(crate::Error::Unsupported(
            "rar: creating archives is not supported (RAR compression is proprietary)".into(),
        ))
    }

    #[cfg(feature = "rar")]
    fn member(&self, path: &Path) -> Result<Option<usize>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("rar: non-UTF-8 path".to_string()))?;
        let key = crate::fs::archive::tree::normalise_path(s);
        Ok(self.st.files.get(&key).copied())
    }
}

impl crate::fs::FilesystemFactory for RarFs {
    type FormatOpts = ();
    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format(dev, opts)
    }
    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open(dev)
    }
}

impl Filesystem for RarFs {
    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        src: crate::fs::FileSource,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.fs.create_file(dev, path, src, meta)
    }

    fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.fs.create_dir(dev, path, meta)
    }

    fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        target: &Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.fs.create_symlink(dev, path, target, meta)
    }

    fn create_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.fs.create_device(dev, path, kind, major, minor, meta)
    }

    fn remove(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<()> {
        self.fs.remove(dev, path)
    }

    fn list(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<Vec<DirEntry>> {
        #[allow(unused_mut)]
        let mut entries = self.fs.list(dev, path)?;
        #[cfg(feature = "rar")]
        if !self.st.links.is_empty() {
            // Hard links share their target's inode.
            let base = path
                .to_str()
                .unwrap_or("/")
                .trim_end_matches('/')
                .to_owned();
            for e in &mut entries {
                let full = crate::fs::archive::tree::normalise_path(&format!("{base}/{}", e.name));
                if let Some(link) = self.st.links.get(&full) {
                    e.inode = link.inode;
                }
            }
        }
        Ok(entries)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn std::io::Read + 'a>> {
        #[cfg(feature = "rar")]
        if let Some(m) = self.member(path)? {
            self.st.check_readable(m)?;
            let len = self.st.members[m].unp_size;
            return Ok(Box::new(imp::Handle::new(&mut self.st, dev, m, len)));
        }
        self.fs.read_file(dev, path)
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn FileReadHandle + 'a>> {
        #[cfg(feature = "rar")]
        if let Some(m) = self.member(path)? {
            self.st.check_readable(m)?;
            let len = match self.st.members[m].unp_size {
                Some(n) => n,
                // The header does not say: decode once to find out.
                None => self.st.measure(dev, m)?,
            };
            return Ok(Box::new(imp::Handle::new(&mut self.st, dev, m, Some(len))));
        }
        self.fs.open_file_ro(dev, path)
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        self.fs.flush(dev)
    }

    fn streams_immediately(&self) -> bool {
        self.fs.streams_immediately()
    }

    fn image_len(&self) -> Option<u64> {
        self.fs.image_len()
    }

    fn mutation_capability(&self) -> MutationCapability {
        self.fs.mutation_capability()
    }

    fn read_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
    ) -> Result<std::path::PathBuf> {
        self.fs.read_symlink(dev, path)
    }

    fn getattr(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<FileAttrs> {
        #[allow(unused_mut)]
        let mut attrs = self.fs.getattr(dev, path)?;
        #[cfg(feature = "rar")]
        if let Some(s) = path.to_str()
            && let Some(link) = self
                .st
                .links
                .get(&crate::fs::archive::tree::normalise_path(s))
        {
            attrs.inode = link.inode;
            attrs.nlink = link.nlink;
        }
        Ok(attrs)
    }
}

#[cfg(feature = "rar")]
mod imp {
    //! Volume assembly and the member read engine.

    use std::collections::HashMap;
    use std::io::{self, Read, Seek, SeekFrom};

    use super::rar_bits::{Src, corrupt};
    use super::rar_crypt::{self as crypt, Blake2sp, Cipher, Rar5Keys};
    use super::rar_hdr::{
        self as hdr, Crypt, Family, Format, Hash, LinkKind, RawFile, Volume, needs_password,
        wrong_password,
    };
    use super::rar_unp15::Unpack15;
    use super::rar_unp20::Unpack20;
    use super::rar_unp29::Unpack29;
    use super::rar_unp50::Unpack50;
    use super::{RarInfo, RarOptions};
    use crate::block::BlockDevice;
    use crate::fs::archive::{ArchiveEntry, ArchiveIndex, Crypto, DataLocator, EntryKind, Method};
    use crate::{Error, Result};

    const DEFAULT_MAX_DICT: u64 = 1 << 30;
    /// Output a decoder may produce beyond a member's declared size before
    /// the stream counts as damaged. Valid streams overshoot by at most
    /// the tail of one match (RAR 1.5/2.0 have no end marker); a damaged
    /// one would otherwise be decoded for as long as its bits last when
    /// the next solid member is wanted.
    const MAX_EXCESS: u64 = 4096;
    const STORE_CHUNK: usize = 64 * 1024;
    /// Keys kept per archive handle (each costs a KDF run to recompute).
    const KEY_CACHE: usize = 64;
    const MAX_VOLUMES: usize = 4096;

    /// One contiguous run of a member's packed data.
    #[derive(Debug, Clone, Copy)]
    pub struct Part {
        /// 0 is the device passed to each call; `n` is extra volume `n - 1`.
        vol: usize,
        off: u64,
        len: u64,
    }

    pub struct Member {
        parts: Vec<Part>,
        pub unp_size: Option<u64>,
        stored: bool,
        family: Family,
        /// Continues the dictionary of `prev`.
        solid: bool,
        /// First member of this member's solid chain.
        chain: usize,
        /// Next member of the chain.
        next: Option<usize>,
        /// Largest dictionary of the chain (on its first member).
        chain_dict: u64,
        hash: Hash,
        crypt: Option<Crypt>,
        /// The first part is in a volume that was not supplied.
        headless: bool,
        /// The last part continues in a volume that was not supplied.
        open_ended: bool,
    }

    pub struct Link {
        pub inode: u32,
        pub nlink: u32,
    }

    pub struct State {
        pub info: RarInfo,
        /// Normalised path → member holding its data.
        pub files: HashMap<String, usize>,
        pub members: Vec<Member>,
        /// Paths in a hard-link group → shared inode and link count.
        pub links: HashMap<String, Link>,
        vols: Vec<Box<dyn BlockDevice>>,
        password: Option<String>,
        max_dict: u64,
        live: Option<Live>,
        /// Decode cursors built so far (a sequential walk of a solid chain
        /// builds one).
        pub rebuilds: usize,
        keys5: Vec<(([u8; 16], u8), Rar5Keys)>,
        keys3: Vec<(Option<[u8; 8]>, ([u8; 16], [u8; 16]))>,
    }

    enum Dec {
        Store,
        V15(Box<Unpack15>),
        V20(Box<Unpack20>),
        V29(Box<Unpack29>),
        V50(Box<Unpack50>),
    }

    enum Hasher {
        None,
        Crc(u32),
        Blake(Box<Blake2sp>),
    }

    impl Hasher {
        fn update(&mut self, data: &[u8]) {
            match self {
                Self::None => {}
                Self::Crc(c) => *c = crate::crc::crc32_append(*c, data),
                Self::Blake(b) => b.update(data),
            }
        }
    }

    /// Read position in a member's packed data.
    struct SrcState {
        part: usize,
        off: u64,
        cipher: Option<Cipher>,
    }

    struct PackedSrc<'a> {
        dev: &'a mut dyn BlockDevice,
        vols: &'a mut [Box<dyn BlockDevice>],
        parts: &'a [Part],
        st: &'a mut SrcState,
    }

    impl PackedSrc<'_> {
        fn raw(&mut self, buf: &mut [u8]) -> Result<usize> {
            let mut got = 0usize;
            while got < buf.len() {
                let Some(p) = self.parts.get(self.st.part) else {
                    break;
                };
                let left = p.len - self.st.off;
                if left == 0 {
                    self.st.part += 1;
                    self.st.off = 0;
                    continue;
                }
                let n = left.min((buf.len() - got) as u64) as usize;
                let at = p
                    .off
                    .checked_add(self.st.off)
                    .ok_or_else(|| corrupt("data offset overflows"))?;
                let dev: &mut dyn BlockDevice = match p.vol {
                    0 => &mut *self.dev,
                    v => self
                        .vols
                        .get_mut(v - 1)
                        .ok_or_else(|| corrupt("volume index"))?
                        .as_mut(),
                };
                dev.read_at(at, &mut buf[got..got + n])?;
                got += n;
                self.st.off += n as u64;
            }
            Ok(got)
        }
    }

    impl Src for PackedSrc<'_> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            let block = self.st.cipher.as_ref().map_or(1, Cipher::block);
            let want = buf.len() / block * block;
            let n = self.raw(&mut buf[..want])?;
            if let Some(c) = self.st.cipher.as_mut() {
                // A trailing partial block (damaged data) passes through.
                c.decrypt(&mut buf[..n / block * block])?;
            }
            Ok(n)
        }
    }

    /// The forward decode cursor: one solid chain, decoded up to some
    /// point of one of its members.
    struct Live {
        chain: usize,
        member: usize,
        dec: Dec,
        src: SrcState,
        out: Vec<u8>,
        out_at: usize,
        /// Bytes of the member decoded so far (clipped to its size).
        produced: u64,
        /// Bytes of the member handed to the reader or skipped.
        delivered: u64,
        /// The decoder reached the end of the member's packed data.
        done: bool,
        hasher: Hasher,
        checked: bool,
        hash_key: Option<[u8; 32]>,
        excess: u64,
        /// Why the member cannot be completed; reported once the bytes
        /// that did decode have been read.
        fail: Option<Error>,
    }

    pub fn open(dev: &mut dyn BlockDevice, opts: RarOptions) -> Result<(ArchiveIndex, State)> {
        let RarOptions {
            password,
            mut volumes,
            max_dictionary,
        } = opts;
        if volumes.len() > MAX_VOLUMES {
            return Err(Error::InvalidArgument("rar: too many volumes".into()));
        }
        let mut st = State {
            info: RarInfo::default(),
            files: HashMap::new(),
            members: Vec::new(),
            links: HashMap::new(),
            vols: Vec::new(),
            password,
            max_dict: max_dictionary.unwrap_or(DEFAULT_MAX_DICT),
            live: None,
            rebuilds: 0,
            keys5: Vec::new(),
            keys3: Vec::new(),
        };
        let mut index = ArchiveIndex::new("rar");

        // Parse every volume; `order` lists (device index, volume).
        let mut parsed: Vec<(usize, Volume)> = Vec::new();
        let mut format = None;
        for i in 0..=volumes.len() {
            let d: &mut dyn BlockDevice = match i {
                0 => &mut *dev,
                n => volumes[n - 1].as_mut(),
            };
            let Some((off, fmt)) = hdr::find_signature(d)? else {
                if i == 0 {
                    return Ok((index, st));
                }
                return Err(Error::InvalidImage(format!(
                    "rar: extra volume {i} is not a RAR archive"
                )));
            };
            if i == 0 {
                st.info.offset = off;
                format = Some(fmt);
            } else if format != Some(fmt) {
                return Err(Error::InvalidImage(format!(
                    "rar: extra volume {i} is a different RAR format than the first"
                )));
            }
            let pw = st.password.clone();
            let vol = match fmt {
                Format::Old => hdr::parse_old(d, off)?,
                Format::V4 => hdr::parse4(d, off, pw.as_deref())?,
                Format::V5 => {
                    let mut keys = |p: &str, salt: &[u8; 16], lg2: u8| st.keys5(p, salt, lg2);
                    hdr::parse5(d, off, pw.as_deref(), &mut keys)?
                }
            };
            parsed.push((i, vol));
        }
        st.vols = std::mem::take(&mut volumes);
        // RAR 5 volumes say which one they are. Older ones do not: RAR 3+
        // flags the first volume, and before that the first volume is the
        // only one that does not open with the continuation of a file. That
        // matters because sorted file names put `.r00` ahead of `.rar`. The
        // other volumes keep the order they were given in.
        if parsed.iter().all(|(_, v)| v.number.is_some()) {
            parsed.sort_by_key(|(_, v)| v.number);
        } else {
            let head = parsed.iter().position(|(_, v)| v.first_volume).or_else(|| {
                let mut heads = parsed
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, v))| v.files.first().is_some_and(|f| !f.split_before))
                    .map(|(i, _)| i);
                match (heads.next(), heads.next()) {
                    (Some(only), None) => Some(only),
                    _ => None,
                }
            });
            if let Some(h) = head
                && h != 0
            {
                let v = parsed.remove(h);
                parsed.insert(0, v);
            }
        }
        if let Some((_, first)) = parsed.iter().find(|(i, _)| *i == 0) {
            st.info.format = match format {
                Some(Format::Old) => 1,
                Some(Format::V4) => 4,
                _ => 5,
            };
            st.info.solid = first.solid;
            st.info.multi_volume = first.is_volume;
            st.info.new_numbering = first.new_numbering;
            st.info.encrypted_headers = first.headers_encrypted;
        }

        // Stitch split files together and build the solid chains.
        let mut raws: Vec<RawFile> = Vec::new();
        let mut open_tail: Option<usize> = None;
        let mut last_packed: Option<usize> = None;
        let mut more_follow = false;
        for (vi, (dev_idx, vol)) in parsed.into_iter().enumerate() {
            more_follow = vol.more_volumes;
            for (fi, f) in vol.files.into_iter().enumerate() {
                let part = Part {
                    vol: dev_idx,
                    off: f.data_off,
                    len: f.pack_size,
                };
                if f.split_before {
                    if let Some(m) = open_tail.take()
                        && fi == 0
                        && raws[m].name == f.name
                    {
                        let mem = &mut st.members[m];
                        mem.parts.push(part);
                        mem.hash = f.hash;
                        // Only the last part's header describes the file's
                        // checksum (earlier parts carry the checksum of
                        // their packed bytes), so its checksum flags win;
                        // the cipher parameters are those of the first part.
                        if let (
                            Some(Crypt::Rar50 { check, tweak, .. }),
                            Some(Crypt::Rar50 {
                                check: c2,
                                tweak: t2,
                                ..
                            }),
                        ) = (mem.crypt.as_mut(), f.crypt.as_ref())
                        {
                            *tweak = *t2;
                            if check.is_none() {
                                *check = *c2;
                            }
                        }
                        mem.unp_size = f.unp_size;
                        mem.open_ended = f.split_after;
                        if f.split_after {
                            open_tail = Some(m);
                        }
                        continue;
                    }
                    if vi == 0 {
                        st.info.missing_volumes = true;
                    }
                }
                open_tail = None;
                let idx = st.members.len();
                let has_data = !f.stored && matches!(f.kind, EntryKind::Regular);
                let mut chain = idx;
                let mut solid = false;
                if has_data {
                    if f.solid
                        && let Some(p) = last_packed
                        && same_decoder(st.members[p].family, f.family)
                    {
                        solid = true;
                        chain = st.members[p].chain;
                        st.members[p].next = Some(idx);
                    }
                    last_packed = Some(idx);
                }
                let dict = f.dict;
                st.members.push(Member {
                    parts: vec![part],
                    unp_size: f.unp_size,
                    stored: f.stored,
                    family: f.family,
                    solid,
                    chain,
                    next: None,
                    chain_dict: dict,
                    hash: f.hash,
                    crypt: f.crypt.clone(),
                    headless: f.split_before,
                    open_ended: f.split_after,
                });
                if chain != idx {
                    let head = &mut st.members[chain];
                    head.chain_dict = head.chain_dict.max(dict);
                }
                if f.split_after {
                    open_tail = Some(idx);
                }
                raws.push(f);
            }
        }
        if more_follow || st.members.iter().any(|m| m.open_ended || m.headless) {
            st.info.missing_volumes = true;
        }

        // Index entries. Link targets stored as data are read now.
        let mut pending_links: Vec<(String, LinkKind, String)> = Vec::new();
        for (m, f) in raws.iter().enumerate() {
            let path = crate::fs::archive::tree::normalise_path(&f.name);
            if path == "/" {
                continue;
            }
            let mem = &st.members[m];
            let packed: u64 = mem.parts.iter().map(|p| p.len).sum();
            let locator = DataLocator {
                offset: mem.parts.first().map_or(0, |p| p.off),
                compressed_len: packed,
                uncompressed_len: mem.unp_size.unwrap_or(0),
                method: Method::Stored,
                crypto: Crypto::None,
                crc32: match mem.hash {
                    Hash::Crc32(c) if mem.crypt.is_none() => Some(c),
                    _ => None,
                },
            };
            let mut e = match f.kind {
                EntryKind::Dir => ArchiveEntry::dir(path.clone()),
                _ => ArchiveEntry::regular(path.clone(), locator),
            };
            e.kind = f.kind;
            e.mode = f.mode;
            e.uid = f.uid.unwrap_or(0);
            e.gid = f.gid.unwrap_or(0);
            e.mtime = f.mtime;
            e.atime = f.atime;
            e.ctime = f.ctime;
            match (&f.link, f.kind) {
                (Some((LinkKind::Symlink, target)), _) => {
                    e.link_target = Some(target.clone());
                    e.data = None;
                }
                (Some((kind, target)), _) => {
                    e.link_target = Some(target.clone());
                    pending_links.push((path.clone(), *kind, target.clone()));
                }
                (None, EntryKind::Symlink) if f.link_in_data => {
                    e.data = None;
                    e.link_target = st.read_small(dev, m, hdr::MAX_LINK).ok().map(|b| {
                        String::from_utf8_lossy(&b)
                            .trim_end_matches('\0')
                            .to_owned()
                    });
                }
                (None, EntryKind::Regular) => {
                    st.files.insert(path.clone(), m);
                }
                _ => e.data = None,
            }
            index.push(e);
        }

        // Hard links and file copies read their target's data.
        let mut groups: HashMap<usize, Vec<String>> = HashMap::new();
        for (path, kind, target) in pending_links {
            let target = crate::fs::archive::tree::normalise_path(&target);
            let Some(&m) = st.files.get(&target) else {
                continue;
            };
            st.files.insert(path.clone(), m);
            if kind == LinkKind::HardLink {
                let g = groups.entry(m).or_insert_with(|| vec![target.clone()]);
                g.push(path);
            }
        }
        for paths in groups.into_values() {
            let Some(first) = paths.first() else {
                continue;
            };
            let inode = index
                .entries()
                .iter()
                .position(|e| &e.path == first)
                .map_or(0, |i| i as u32 + 1);
            let nlink = paths.len() as u32;
            for p in paths {
                st.links.insert(p, Link { inode, nlink });
            }
        }
        // Give linked entries their target's size.
        let sizes: HashMap<String, u64> = st
            .files
            .iter()
            .map(|(p, &m)| (p.clone(), st.members[m].unp_size.unwrap_or(0)))
            .collect();
        let mut fixed = ArchiveIndex::new("rar");
        for e in index.entries() {
            let mut e = e.clone();
            if e.link_target.is_some()
                && let (Some(d), Some(&size)) = (e.data.as_mut(), sizes.get(&e.path))
            {
                d.uncompressed_len = size;
            }
            fixed.push(e);
        }
        st.live = None;
        Ok((fixed, st))
    }

    fn same_decoder(a: Family, b: Family) -> bool {
        matches!(
            (a, b),
            (Family::V15, Family::V15)
                | (Family::V20, Family::V20)
                | (Family::V29, Family::V29)
                | (Family::V50 { .. }, Family::V50 { .. })
        )
    }

    impl State {
        fn keys5(&mut self, password: &str, salt: &[u8; 16], lg2: u8) -> Result<Rar5Keys> {
            if let Some((_, k)) = self.keys5.iter().find(|(id, _)| id == &(*salt, lg2)) {
                return Ok(k.clone());
            }
            let k = crypt::rar5_kdf(password.as_bytes(), salt, lg2)?;
            if self.keys5.len() >= KEY_CACHE {
                self.keys5.remove(0);
            }
            self.keys5.push(((*salt, lg2), k.clone()));
            Ok(k)
        }

        fn keys3(&mut self, password: &str, salt: Option<[u8; 8]>) -> ([u8; 16], [u8; 16]) {
            if let Some((_, k)) = self.keys3.iter().find(|(s, _)| *s == salt) {
                return *k;
            }
            let k = crypt::rar3_kdf(password, salt.as_ref());
            if self.keys3.len() >= KEY_CACHE {
                self.keys3.remove(0);
            }
            self.keys3.push((salt, k));
            k
        }

        /// Refuse members that cannot be read at all, before a handle is
        /// handed out.
        pub fn check_readable(&self, m: usize) -> Result<()> {
            let mem = self.members.get(m).ok_or_else(|| corrupt("member index"))?;
            if mem.headless {
                return Err(Error::InvalidArgument(
                    "rar: member starts in an earlier volume that was not supplied".into(),
                ));
            }
            if mem.open_ended {
                return Err(Error::InvalidArgument(
                    "rar: member continues in a later volume that was not supplied".into(),
                ));
            }
            if mem.crypt.is_some() && self.password.is_none() {
                return Err(needs_password());
            }
            if let Family::Unknown(v) = mem.family
                && !mem.stored
            {
                return Err(Error::Unsupported(format!(
                    "rar: compression version {v} is not supported"
                )));
            }
            Ok(())
        }

        fn cipher_for(&mut self, m: usize) -> Result<(Option<Cipher>, Option<[u8; 32]>)> {
            let Some(c) = self.members[m].crypt.clone() else {
                return Ok((None, None));
            };
            let pw = self.password.clone().ok_or_else(needs_password)?;
            Ok(match c {
                Crypt::Rar13 => (Some(Cipher::rar13(pw.as_bytes())), None),
                Crypt::Rar15 => (Some(Cipher::rar15(pw.as_bytes())), None),
                Crypt::Rar20 => (Some(Cipher::rar20(pw.as_bytes())), None),
                Crypt::Rar30 { salt } => {
                    let (key, iv) = self.keys3(&pw, salt);
                    (Some(Cipher::aes128(&key, &iv)?), None)
                }
                Crypt::Rar50 {
                    salt,
                    iv,
                    lg2,
                    check,
                    tweak,
                } => {
                    if lg2 == u8::MAX {
                        return Err(Error::Unsupported(
                            "rar: unknown RAR 5 encryption version".into(),
                        ));
                    }
                    let k = self.keys5(&pw, &salt, lg2)?;
                    if let Some(c) = check
                        && c != k.check
                    {
                        return Err(wrong_password());
                    }
                    (
                        Some(Cipher::aes256(&k.key, &iv)?),
                        tweak.then_some(k.hash_key),
                    )
                }
            })
        }

        fn new_decoder(&self, chain: usize) -> Result<Dec> {
            let head = &self.members[chain];
            if head.stored {
                return Ok(Dec::Store);
            }
            Ok(match head.family {
                Family::V15 => Dec::V15(Box::new(Unpack15::new())),
                Family::V20 => Dec::V20(Box::new(Unpack20::new())),
                Family::V29 => Dec::V29(Box::new(Unpack29::new())),
                Family::V50 { .. } => Dec::V50(Box::new(Unpack50::new(
                    head.chain_dict.max(0x2_0000),
                    self.max_dict,
                ))),
                Family::Unknown(v) => {
                    return Err(Error::Unsupported(format!(
                        "rar: compression version {v} is not supported"
                    )));
                }
            })
        }

        /// Point the cursor at the start of member `m`, which is either the
        /// head of its chain or the successor of the member just decoded.
        fn start_member(&mut self, m: usize) -> Result<()> {
            let (cipher, hash_key) = self.cipher_for(m)?;
            let mem = &self.members[m];
            let size = mem.unp_size.unwrap_or(u64::MAX);
            let hasher = match mem.hash {
                Hash::None => Hasher::None,
                Hash::Crc32(_) => Hasher::Crc(0),
                Hash::Blake2sp(_) => Hasher::Blake(Box::new(Blake2sp::new())),
            };
            let solid = mem.solid;
            let family = mem.family;
            let live = self.live.as_mut().ok_or_else(|| corrupt("no cursor"))?;
            match &mut live.dec {
                Dec::Store => {}
                Dec::V15(d) => d.begin(size, solid),
                Dec::V20(d) => d.begin(size, solid),
                Dec::V29(d) => d.begin(solid),
                Dec::V50(d) => d.begin(solid, matches!(family, Family::V50 { wide: true })),
            }
            live.member = m;
            live.src = SrcState {
                part: 0,
                off: 0,
                cipher,
            };
            live.out.clear();
            live.out_at = 0;
            live.produced = 0;
            live.delivered = 0;
            live.done = false;
            live.hasher = hasher;
            live.checked = false;
            live.hash_key = hash_key;
            live.excess = 0;
            live.fail = None;
            Ok(())
        }

        fn rebuild(&mut self, chain: usize) -> Result<()> {
            // Free the old dictionary before allocating the next.
            self.live = None;
            let dec = self.new_decoder(chain)?;
            self.live = Some(Live {
                chain,
                member: chain,
                dec,
                src: SrcState {
                    part: 0,
                    off: 0,
                    cipher: None,
                },
                out: Vec::new(),
                out_at: 0,
                produced: 0,
                delivered: 0,
                done: false,
                hasher: Hasher::None,
                checked: false,
                hash_key: None,
                excess: 0,
                fail: None,
            });
            self.rebuilds += 1;
            self.start_member(chain)
        }

        fn verify(mem: &Member, l: &mut Live) -> Result<()> {
            let bad = || {
                if mem.crypt.is_some() {
                    Error::InvalidImage(
                        "rar: checksum mismatch (wrong password or damaged data)".into(),
                    )
                } else {
                    Error::InvalidImage("rar: checksum mismatch (damaged data)".into())
                }
            };
            match (&mem.hash, std::mem::replace(&mut l.hasher, Hasher::None)) {
                (Hash::Crc32(want), Hasher::Crc(got)) => {
                    let got = match &l.hash_key {
                        Some(k) => crypt::rar5_tweak_crc(k, got),
                        None => got,
                    };
                    if *want != got { Err(bad()) } else { Ok(()) }
                }
                (Hash::Blake2sp(want), Hasher::Blake(b)) => {
                    let got = b.finish();
                    let got = match &l.hash_key {
                        Some(k) => crypt::rar5_tweak_blake(k, &got),
                        None => got,
                    };
                    if *want != got { Err(bad()) } else { Ok(()) }
                }
                _ => Ok(()),
            }
        }

        /// Decode the next chunk of the current member into `live.out`.
        fn pump(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
            let res = self.pump_inner(dev);
            if res.is_err() {
                self.live = None;
            }
            res
        }

        fn pump_inner(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
            let State {
                members,
                vols,
                live,
                ..
            } = self;
            let l = live.as_mut().ok_or_else(|| corrupt("no cursor"))?;
            let mem = members.get(l.member).ok_or_else(|| corrupt("member"))?;
            let size = mem.unp_size.unwrap_or(u64::MAX);
            l.out.clear();
            l.out_at = 0;
            let mut src = PackedSrc {
                dev,
                vols,
                parts: &mem.parts,
                st: &mut l.src,
            };
            let res = match &mut l.dec {
                Dec::Store => {
                    l.out.resize(STORE_CHUNK, 0);
                    src.read(&mut l.out).map(|n| {
                        l.out.truncate(n);
                        n == 0
                    })
                }
                Dec::V15(d) => d.run(&mut src, &mut l.out),
                Dec::V20(d) => d.run(&mut src, &mut l.out),
                Dec::V29(d) => d.run(&mut src, &mut l.out),
                Dec::V50(d) => d.run(&mut src, &mut l.out),
            };
            match res {
                Ok(done) => l.done = done,
                // Whatever follows a complete member (cipher padding, a
                // damaged trailer) does not concern its data.
                Err(_) if l.produced >= size => {
                    l.out.clear();
                    l.done = true;
                }
                Err(e) => {
                    l.fail = Some(e);
                    l.done = true;
                }
            }
            let room = size - l.produced;
            if l.out.len() as u64 > room {
                l.excess += l.out.len() as u64 - room;
                l.out.truncate(room as usize);
                if l.excess > MAX_EXCESS {
                    return Err(corrupt("data continues past the member's declared size"));
                }
            }
            l.hasher.update(&l.out);
            l.produced += l.out.len() as u64;
            if (l.done || l.produced >= size) && !l.checked && l.fail.is_none() {
                l.checked = true;
                if mem.unp_size.is_some() && l.produced < size {
                    l.fail = Some(corrupt("packed data ends before the member is complete"));
                } else if let Err(e) = Self::verify(mem, l) {
                    l.fail = Some(e);
                }
            }
            Ok(())
        }

        /// Bring the cursor to offset `off` of member `m`.
        fn position(&mut self, dev: &mut dyn BlockDevice, m: usize, off: u64) -> Result<()> {
            let chain = self.members.get(m).ok_or_else(|| corrupt("member"))?.chain;
            let reusable = matches!(&self.live, Some(l) if l.chain == chain
                && (l.member < m || (l.member == m && l.delivered <= off)));
            if !reusable {
                self.rebuild(chain)?;
            }
            loop {
                let l = self.live.as_mut().ok_or_else(|| corrupt("no cursor"))?;
                if l.member == m {
                    break;
                }
                if let Some(e) = l.fail.take() {
                    self.live = None;
                    return Err(e);
                }
                if !l.done {
                    self.pump(dev)?;
                    continue;
                }
                let next = self.members[l.member]
                    .next
                    .ok_or_else(|| corrupt("solid chain"))?;
                if let Err(e) = self.start_member(next) {
                    self.live = None;
                    return Err(e);
                }
            }
            loop {
                let l = self.live.as_mut().ok_or_else(|| corrupt("no cursor"))?;
                if l.delivered >= off {
                    return Ok(());
                }
                let avail = (l.out.len() - l.out_at) as u64;
                if avail == 0 {
                    let size = self.members[m].unp_size.unwrap_or(u64::MAX);
                    if let Some(e) = l.fail.take() {
                        self.live = None;
                        return Err(e);
                    }
                    if l.done || l.produced >= size {
                        return Ok(());
                    }
                    self.pump(dev)?;
                    continue;
                }
                let n = avail.min(off - l.delivered);
                l.out_at += n as usize;
                l.delivered += n;
            }
        }

        /// Read member `m` at offset `off`. Returns 0 at end of file.
        pub fn read_at(
            &mut self,
            dev: &mut dyn BlockDevice,
            m: usize,
            off: u64,
            buf: &mut [u8],
        ) -> Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            // A member that could not be completed (truncated, damaged,
            // checksum mismatch) reports that once the reader has consumed
            // the bytes that did decode, instead of a clean end of file.
            if let Some(l) = self.live.as_mut()
                && l.member == m
                && l.delivered == off
                && l.out_at >= l.out.len()
                && let Some(e) = l.fail.take()
            {
                self.live = None;
                return Err(e);
            }
            let mem = self.members.get(m).ok_or_else(|| corrupt("member"))?;
            let size = mem.unp_size.unwrap_or(u64::MAX);
            if off >= size {
                return Ok(0);
            }
            // Stored, unencrypted data is addressable directly; only a
            // read that runs from the start goes through the cursor (and
            // so through the checksum).
            let at_cursor =
                matches!(&self.live, Some(l) if l.member == m && l.delivered == off && off != 0);
            if mem.stored && mem.crypt.is_none() && off != 0 && !at_cursor {
                return self.read_stored(dev, m, off, buf);
            }
            self.position(dev, m, off)?;
            loop {
                let l = self.live.as_mut().ok_or_else(|| corrupt("no cursor"))?;
                let avail = l.out.len() - l.out_at;
                if avail > 0 {
                    let n = avail.min(buf.len());
                    buf[..n].copy_from_slice(&l.out[l.out_at..l.out_at + n]);
                    l.out_at += n;
                    l.delivered += n as u64;
                    return Ok(n);
                }
                if let Some(e) = l.fail.take() {
                    self.live = None;
                    return Err(e);
                }
                if l.done || l.produced >= size {
                    return Ok(0);
                }
                self.pump(dev)?;
            }
        }

        fn read_stored(
            &mut self,
            dev: &mut dyn BlockDevice,
            m: usize,
            off: u64,
            buf: &mut [u8],
        ) -> Result<usize> {
            let State { members, vols, .. } = self;
            let mem = &members[m];
            let size = mem.unp_size.unwrap_or(u64::MAX);
            let want = (buf.len() as u64).min(size - off) as usize;
            // Find the part holding `off`.
            let mut skip = off;
            let mut part = 0usize;
            while let Some(p) = mem.parts.get(part) {
                if skip < p.len {
                    break;
                }
                skip -= p.len;
                part += 1;
            }
            let mut st = SrcState {
                part,
                off: skip,
                cipher: None,
            };
            PackedSrc {
                dev,
                vols,
                parts: &mem.parts,
                st: &mut st,
            }
            .raw(&mut buf[..want])
        }

        /// Read a whole small member (a link target stored as data).
        pub fn read_small(
            &mut self,
            dev: &mut dyn BlockDevice,
            m: usize,
            max: u64,
        ) -> Result<Vec<u8>> {
            self.check_readable(m)?;
            let size = self.members[m].unp_size.unwrap_or(max).min(max) as usize;
            let mut out = vec![0u8; size];
            let mut got = 0usize;
            while got < size {
                let n = self.read_at(dev, m, got as u64, &mut out[got..])?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            out.truncate(got);
            Ok(out)
        }

        /// Decode member `m` once to learn a size its header omits.
        pub fn measure(&mut self, dev: &mut dyn BlockDevice, m: usize) -> Result<u64> {
            let mut buf = vec![0u8; 64 * 1024];
            let mut total = 0u64;
            loop {
                let n = self.read_at(dev, m, total, &mut buf)?;
                if n == 0 {
                    break;
                }
                total += n as u64;
            }
            if let Some(mem) = self.members.get_mut(m) {
                mem.unp_size = Some(total);
            }
            Ok(total)
        }

        #[cfg(test)]
        pub fn cursor(&self) -> Option<(usize, u64, bool)> {
            self.live.as_ref().map(|l| (l.member, l.produced, l.done))
        }
    }

    /// Seekable reader over one member, decoding through the archive's
    /// cursor on demand.
    pub struct Handle<'a> {
        st: &'a mut State,
        dev: &'a mut dyn BlockDevice,
        member: usize,
        pos: u64,
        len: Option<u64>,
    }

    impl<'a> Handle<'a> {
        pub fn new(
            st: &'a mut State,
            dev: &'a mut dyn BlockDevice,
            member: usize,
            len: Option<u64>,
        ) -> Self {
            Self {
                st,
                dev,
                member,
                pos: 0,
                len,
            }
        }
    }

    impl Read for Handle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self
                .st
                .read_at(self.dev, self.member, self.pos, buf)
                .map_err(|e| match e {
                    Error::Io(e) => e,
                    e => io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
                })?;
            self.pos += n as u64;
            Ok(n)
        }
    }

    impl Seek for Handle<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            let len = self.len.unwrap_or(0) as i128;
            let target = match pos {
                SeekFrom::Start(n) => n as i128,
                SeekFrom::Current(d) => self.pos as i128 + d as i128,
                SeekFrom::End(d) => len + d as i128,
            };
            if !(0..=u64::MAX as i128).contains(&target) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "rar: seek before the start of the file",
                ));
            }
            self.pos = target as u64;
            Ok(self.pos)
        }
    }

    impl crate::fs::FileReadHandle for Handle<'_> {
        fn len(&self) -> u64 {
            self.len.unwrap_or(0)
        }
    }
}

#[cfg(all(test, feature = "rar"))]
mod tests {
    use std::io::Read;
    use std::path::Path;

    use super::*;
    use crate::block::MemoryBackend;

    /// The block scan reads through a read-ahead window: 300 small stored
    /// members take a read or two rather than two per block.
    #[test]
    fn scan_reads_small_members_through_a_window() {
        use crate::block::test_util::Counting;
        let mut arc = b"Rar!\x1A\x07\x01\x00".to_vec();
        for i in 0..300 {
            let body = format!("member {i}\n");
            let name = format!("f{i:03}");
            // type 2 (file), flags HFLAG_DATA, data size, file flags 0,
            // unpacked size, attributes 0, compression info 0 (store, not
            // solid), host OS 0, name length, name. Every vint is < 128.
            let n = body.len() as u8;
            let mut hdr = vec![2u8, 0x02, n, 0, n, 0, 0, 0, name.len() as u8];
            hdr.extend_from_slice(name.as_bytes());
            arc.extend_from_slice(&[0u8; 4]); // header CRC (unchecked)
            arc.push(hdr.len() as u8);
            arc.extend_from_slice(&hdr);
            arc.extend_from_slice(body.as_bytes());
        }
        arc.extend_from_slice(&[0u8; 4]);
        arc.extend_from_slice(&[2, 5, 0]); // end-of-archive block
        let mut dev = Counting::new(dev_from(&arc));
        let fs = RarFs::open(&mut dev).unwrap();
        assert_eq!(fs.st.files.len(), 300);
        // One read finds the signature; the scan itself takes a few more.
        assert!(dev.reads <= 5, "scan read {} times", dev.reads);
        assert_eq!(read_file(&arc, "/f123").unwrap(), b"member 123\n");
        assert_eq!(read_file(&arc, "/f299").unwrap(), b"member 299\n");
    }

    // The fixtures were created with `rar a -ma5` over these exact files and
    // verified with `unrar t`.
    fn hello() -> Vec<u8> {
        b"Hello, RAR5 reader!\n".repeat(50)
    }
    fn lorem() -> Vec<u8> {
        b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(40)
    }

    fn dev_from(arc: &[u8]) -> MemoryBackend {
        let mut dev = MemoryBackend::new(arc.len().max(1) as u64);
        dev.write_at(0, arc).unwrap();
        dev
    }

    fn read_file(arc: &[u8], path: &str) -> Result<Vec<u8>> {
        let mut dev = dev_from(arc);
        let mut fs = RarFs::open(&mut dev)?;
        let mut r = fs.read_file(&mut dev, Path::new(path))?;
        let mut out = Vec::new();
        r.read_to_end(&mut out).map_err(crate::Error::from)?;
        Ok(out)
    }

    /// A 10-byte vint can carry bit 63, so a crafted `head_size` of
    /// `u64::MAX` wrapped `header_start + head_size` past the bounds check
    /// and drove an enormous read. It must end the scan cleanly instead.
    #[test]
    fn wrapped_header_size_ends_scan() {
        let mut arc = b"Rar!\x1A\x07\x01\x00".to_vec();
        arc.extend_from_slice(&[0u8; 4]); // header CRC (unchecked here)
        arc.extend_from_slice(&[0xFF; 9]); // vint continuation bytes
        arc.push(0x01); // final byte: sets bit 63 → head_size = u64::MAX
        arc.resize(64, 0);
        let mut dev = dev_from(&arc);
        let mut fs = RarFs::open(&mut dev).unwrap();
        assert!(fs.list(&mut dev, Path::new("/")).unwrap().is_empty());
    }

    #[test]
    fn store_archive_round_trip() {
        let arc = include_bytes!("testdata/store5.rar");
        assert_eq!(read_file(arc, "/hello.txt").unwrap(), hello());
        assert_eq!(read_file(arc, "/lorem.txt").unwrap(), lorem());

        let mut dev = dev_from(arc);
        let mut fs = RarFs::open(&mut dev).unwrap();
        let root = fs.list(&mut dev, Path::new("/")).unwrap();
        let names: Vec<_> = root.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"hello.txt") && names.contains(&"lorem.txt"),
            "{names:?}"
        );
    }

    /// Compressed (`-m3`) archive.
    #[test]
    fn compressed_archive_round_trip() {
        let arc = include_bytes!("testdata/comp5.rar");
        assert_eq!(read_file(arc, "/hello.txt").unwrap(), hello());
        assert_eq!(read_file(arc, "/lorem.txt").unwrap(), lorem());
    }

    /// Cross-check our extraction of the committed compressed fixture against
    /// the reference `unrar` tool, when it's installed.
    #[test]
    fn matches_unrar_reference() {
        use std::process::Command;
        if Command::new("unrar").arg("--help").output().is_err() {
            eprintln!("skipping: unrar not installed");
            return;
        }
        let arc = include_bytes!("testdata/comp5.rar");
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(tmp.as_file_mut(), arc).unwrap();
        for name in ["hello.txt", "lorem.txt"] {
            // `unrar p` prints the file to stdout; `-inul`/`-idq` silence it.
            let out = Command::new("unrar")
                .args(["p", "-inul", tmp.path().to_str().unwrap(), name])
                .output()
                .unwrap();
            assert!(out.status.success(), "unrar p failed for {name}");
            assert_eq!(
                read_file(arc, &format!("/{name}")).unwrap(),
                out.stdout,
                "reader vs unrar mismatch for {name}"
            );
        }
    }

    /// Solid archive: the second member (`lorem.txt`) continues the first's
    /// LZ window, so it decodes through the shared cursor.
    #[test]
    fn solid_two_member_round_trip() {
        let arc = include_bytes!("testdata/solid5.rar");
        assert_eq!(read_file(arc, "/hello.txt").unwrap(), hello());
        assert_eq!(read_file(arc, "/lorem.txt").unwrap(), lorem());
    }

    // The `solidmulti5.rar` fixture was built with
    //   rar a -ma5 -s -m5 solidmulti5.rar alpha.txt beta.txt gamma.txt big.txt
    // over files that deliberately share a long recurring phrase, so later
    // members genuinely back-reference earlier members' window. `rar` stores
    // them alphabetically: alpha, beta, big, gamma.
    const SHARED: &str = "The quick brown fox jumps over the lazy dog while the lazy dog sleeps. ";
    fn alpha() -> Vec<u8> {
        format!(
            "{}{}",
            SHARED.repeat(30),
            "alpha-unique-padding ".repeat(20)
        )
        .into_bytes()
    }
    fn beta() -> Vec<u8> {
        format!("{}{}", "beta intro ".repeat(5), SHARED.repeat(50)).into_bytes()
    }
    fn gamma() -> Vec<u8> {
        format!(
            "{}{}",
            "Lorem ipsum dolor sit amet. ".repeat(15),
            SHARED.repeat(25)
        )
        .into_bytes()
    }
    fn big() -> Vec<u8> {
        format!("{}{}", SHARED.repeat(200), "0123456789 ".repeat(500)).into_bytes()
    }
    /// Members in the archive's stored (alphabetical) order.
    fn multi_members() -> [(&'static str, Vec<u8>); 4] {
        [
            ("alpha.txt", alpha()),
            ("beta.txt", beta()),
            ("big.txt", big()),
            ("gamma.txt", gamma()),
        ]
    }

    /// Every member of a 4-file solid group decodes to its exact contents.
    #[test]
    fn solid_multi_member_round_trip() {
        let arc = include_bytes!("testdata/solidmulti5.rar");
        for (name, want) in multi_members() {
            assert_eq!(
                read_file(arc, &format!("/{name}")).unwrap(),
                want,
                "mismatch for {name}"
            );
        }
    }

    /// Reading the whole solid group in archive order through one `RarFs`
    /// decompresses it **once**: the forward cursor is built a single time and
    /// never rewinds. (Reading an earlier member afterwards forces a rebuild.)
    #[test]
    fn solid_group_decoded_once_in_order() {
        let arc = include_bytes!("testdata/solidmulti5.rar");
        let mut dev = dev_from(arc);
        let mut fs = RarFs::open(&mut dev).unwrap();
        for (name, want) in multi_members() {
            let mut r = fs
                .read_file(&mut dev, Path::new(&format!("/{name}")))
                .unwrap();
            let mut out = Vec::new();
            r.read_to_end(&mut out).unwrap();
            drop(r);
            assert_eq!(out, want, "mismatch for {name}");
        }
        // One build for the group; the cursor advanced straight through.
        assert_eq!(
            fs.st.rebuilds, 1,
            "group should decode exactly once in order"
        );
        let (member, produced, _) = fs.st.cursor().unwrap();
        assert_eq!(member, fs.st.files["/gamma.txt"]);
        assert_eq!(produced, gamma().len() as u64);

        // A backward read (earlier member) now forces exactly one rebuild.
        let mut r = fs.read_file(&mut dev, Path::new("/alpha.txt")).unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        drop(r);
        assert_eq!(out, alpha());
        assert_eq!(fs.st.rebuilds, 2, "backward seek should rebuild once");
    }

    /// Cross-check the solid fixture against the reference `unrar`.
    #[test]
    fn solid_matches_unrar_reference() {
        use std::process::Command;
        if Command::new("unrar").arg("--help").output().is_err() {
            eprintln!("skipping: unrar not installed");
            return;
        }
        let arc = include_bytes!("testdata/solidmulti5.rar");
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(tmp.as_file_mut(), arc).unwrap();
        for (name, _) in multi_members() {
            let out = Command::new("unrar")
                .args(["p", "-inul", tmp.path().to_str().unwrap(), name])
                .output()
                .unwrap();
            assert!(out.status.success(), "unrar p failed for {name}");
            assert_eq!(
                read_file(arc, &format!("/{name}")).unwrap(),
                out.stdout,
                "reader vs unrar mismatch for {name}"
            );
        }
    }

    #[test]
    fn volume_names_follow_both_schemes() {
        assert_eq!(
            next_volume_name("a.part1.rar", true).unwrap(),
            "a.part2.rar"
        );
        assert_eq!(
            next_volume_name("a.part09.rar", true).unwrap(),
            "a.part10.rar"
        );
        assert_eq!(next_volume_name("a.rar", false).unwrap(), "a.r00");
        assert_eq!(next_volume_name("a.r00", false).unwrap(), "a.r01");
        assert_eq!(next_volume_name("a.r99", false).unwrap(), "a.s00");
    }

    /// Read every member of `arc` and report how often each decoder path
    /// ran.
    fn paths_hit(
        arc: &[u8],
        password: Option<&str>,
    ) -> std::collections::BTreeMap<&'static str, u32> {
        let _ = rar_bits::probe::take();
        let mut dev = dev_from(arc);
        let mut fs = RarFs::open_with_password(&mut dev, password).unwrap();
        let mut files: Vec<String> = fs.st.files.keys().cloned().collect();
        files.sort();
        for f in files {
            let mut r = fs.read_file(&mut dev, Path::new(&f)).unwrap();
            let mut out = Vec::new();
            r.read_to_end(&mut out).unwrap();
        }
        rar_bits::probe::take()
    }

    /// The integration tests (`tests/rar.rs`) compare these fixtures with
    /// their inputs; this pins down that each one really contains the
    /// filter or coder it is there to cover, which the public API cannot
    /// show.
    #[test]
    fn fixtures_exercise_the_paths_they_are_there_for() {
        macro_rules! fx {
            ($name:literal) => {
                (
                    $name,
                    &include_bytes!(concat!("../../../tests/rar_", $name))[..],
                )
            };
        }
        let cases: &[((&str, &[u8]), &[&str])] = &[
            // RAR 5: all four filters.
            (fx!("v5_filters.rar"), &["v50.delta", "v50.e8"]),
            (fx!("v5_e8.rar"), &["v50.e8"]),
            (fx!("v5_m5.rar"), &["v50.e8e9"]),
            (fx!("v5_arm.rar"), &["v50.arm"]),
            // RAR 3.x/4.x: the six standard filter programs.
            (fx!("v4_filters.rar"), &["v29.audio", "v29.delta", "v29.e8"]),
            (fx!("v4_e8.rar"), &["v29.e8"]),
            (fx!("v4_m5.rar"), &["v29.e8e9"]),
            (fx!("v4_delta.rar"), &["v29.delta"]),
            (fx!("v4_rgb.rar"), &["v29.rgb"]),
            (fx!("v4_itanium.rar"), &["v29.itanium"]),
            // PPMd: fresh models, a model continued into the next solid
            // member, and an arena small enough to be exhausted.
            (fx!("v4_ppmd.rar"), &["v29.ppm_block"]),
            (fx!("v4_r393_ppmd.rar"), &["v29.ppm_block"]),
            (
                fx!("v4_ppmd_solid.rar"),
                &["v29.ppm_block", "v29.ppm_continue"],
            ),
            (fx!("v4_ppmd_arena.rar"), &["v29.ppm_block", "ppmd.glue"]),
            // RAR 2.0 multimedia blocks, RAR 1.5 literal-run mode.
            (fx!("r20mm.rar"), &["v20.audio_tables"]),
            (fx!("r20mms.rar"), &["v20.audio_tables"]),
            (fx!("r15sol.rar"), &["v15.literal_run"]),
        ];
        for ((name, arc), want) in cases {
            let hit = paths_hit(arc, None);
            for w in *want {
                assert!(
                    hit.contains_key(w),
                    "{name}: {w} not exercised; ran {hit:?}"
                );
            }
            if *name == "v4_ppmd_arena.rar" {
                // One start plus at least one restart on exhaustion.
                assert!(hit["ppmd.restart"] >= 2, "{hit:?}");
            }
        }
    }

    /// `rar -oi` stores a duplicate file as a reference: both names read
    /// the one member. The hard link in the same archive does too.
    #[test]
    fn file_references_share_their_target_member() {
        let arc = include_bytes!("../../../tests/rar_v5_links.rar");
        let mut dev = dev_from(arc);
        let fs = RarFs::open(&mut dev).unwrap();
        let text = fs.st.files["/text.txt"];
        assert_eq!(fs.st.files["/hard-to-text"], text);
        assert_eq!(fs.st.files["/copy-of-text.txt"], text);
        assert_eq!(fs.st.links.len(), 2);
    }

    /// RAR 5 header for a stored file, hand-built (vints all below 128);
    /// the header CRC of unencrypted headers is not checked.
    fn rar5_stored(name: &str, body: &[u8], extra: &[u8]) -> Vec<u8> {
        // type 2, flags (extra | data), extra size, data size, file flags
        // 0, unpacked size, attributes, compression info 0, host OS 1.
        let n = body.len() as u8;
        let mut hdr = vec![2u8, 0x03, extra.len() as u8, n, 0, n, 0, 0, 1];
        hdr.push(name.len() as u8);
        hdr.extend_from_slice(name.as_bytes());
        hdr.extend_from_slice(extra);
        let mut out = vec![0u8; 4];
        out.push(hdr.len() as u8);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(body);
        out
    }

    /// Hand-built: `rar` on the fixture host records owner names only, so
    /// the numeric form of the owner record is covered by a crafted header.
    #[test]
    fn numeric_owner_ids_are_read() {
        let mut arc = b"Rar!\x1A\x07\x01\x00".to_vec();
        // Record size 6, type 6 (owner), flags 0x0F: user name "u", group
        // name "g", uid 100, gid 50.
        let owner = [8u8, 6, 0x0F, 1, b'u', 1, b'g', 100, 50];
        arc.extend_from_slice(&rar5_stored("owned", b"data", &owner));
        arc.extend_from_slice(&rar5_stored("plain", b"more", &[]));
        let mut dev = dev_from(&arc);
        let mut fs = RarFs::open(&mut dev).unwrap();
        let a = fs.getattr(&mut dev, Path::new("/owned")).unwrap();
        assert_eq!((a.uid, a.gid), (100, 50));
        let b = fs.getattr(&mut dev, Path::new("/plain")).unwrap();
        assert_eq!((b.uid, b.gid), (0, 0));
        assert_eq!(read_file(&arc, "/owned").unwrap(), b"data");
        assert_eq!(read_file(&arc, "/plain").unwrap(), b"more");
    }

    /// Hand-built RAR 1.3/1.4 (`RE~^`) archive with one stored member. No
    /// tool that writes this format could be obtained, so this only shows
    /// the container layout is parsed as documented; the RAR 1.3 cipher
    /// and the format's packed members have no reference fixture.
    #[test]
    fn rar13_container_layout() {
        let body = b"stored in the oldest layout\n";
        let name = b"OLD.TXT";
        let mut arc = b"RE~^".to_vec();
        arc.extend_from_slice(&7u16.to_le_bytes()); // main header size
        arc.push(0); // archive flags
        arc.extend_from_slice(&(body.len() as u32).to_le_bytes()); // packed
        arc.extend_from_slice(&(body.len() as u32).to_le_bytes()); // unpacked
        arc.extend_from_slice(&0u16.to_le_bytes()); // checksum (not verified)
        arc.extend_from_slice(&(21 + name.len() as u16).to_le_bytes());
        arc.extend_from_slice(&0x5264_28C4u32.to_le_bytes()); // DOS time
        arc.push(0x20); // attributes
        arc.push(0); // flags
        arc.push(2); // version
        arc.push(name.len() as u8);
        arc.push(0); // method: stored
        arc.extend_from_slice(name);
        arc.extend_from_slice(body);
        let mut dev = dev_from(&arc);
        let mut fs = RarFs::open(&mut dev).unwrap();
        assert_eq!(fs.info().format, 1);
        let names: Vec<_> = fs
            .list(&mut dev, Path::new("/"))
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.size))
            .collect();
        assert_eq!(names, [("OLD.TXT".to_owned(), body.len() as u64)]);
        assert_eq!(read_file(&arc, "/OLD.TXT").unwrap(), body);
    }

    /// Hand-built: the reference tools always fill in the unpacked size
    /// (even for data piped in), so the "size unknown" flag of RAR 5 is
    /// covered by a crafted header. The size is found by reading.
    #[test]
    fn unknown_unpacked_size_is_measured() {
        use std::io::{Seek, SeekFrom};
        let body = b"a member whose header does not say how long it is";
        let mut arc = b"Rar!\x1A\x07\x01\x00".to_vec();
        // type 2, flags (data), data size, file flags 0x08 (size unknown),
        // unpacked size 0, attributes 0, compression info 0, host OS 1.
        let hdr = [2u8, 0x02, body.len() as u8, 0x08, 0, 0, 0, 1, 1, b'u'];
        arc.extend_from_slice(&[0u8; 4]);
        arc.push(hdr.len() as u8);
        arc.extend_from_slice(&hdr);
        arc.extend_from_slice(body);
        assert_eq!(read_file(&arc, "/u").unwrap(), body);
        let mut dev = dev_from(&arc);
        let mut fs = RarFs::open(&mut dev).unwrap();
        let mut h = fs.open_file_ro(&mut dev, Path::new("/u")).unwrap();
        assert_eq!(h.len(), body.len() as u64);
        h.seek(SeekFrom::Start(9)).unwrap();
        let mut rest = Vec::new();
        h.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, &body[9..]);
    }

    #[test]
    fn handle_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<RarFs>();
    }
}
