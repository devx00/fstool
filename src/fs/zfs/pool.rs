//! The storage pool allocator and DMU layers: block pointers (DVAs, gang
//! blocks, embedded data, ditto copies), checksum verification,
//! decompression, dnodes and object sets.

use std::collections::HashMap;
use std::sync::Arc;

use super::crypt::DsKey;
use super::vdev::{self, Devs, Vdev};
use super::{En, bad, cksum, compress};
use crate::block::BlockDevice;
use crate::{Error, Result};

/// Largest block ZFS ever writes (`SPA_MAXBLOCKSIZE`).
pub(crate) const MAX_BLOCK: usize = 16 << 20;
const BP_SIZE: usize = 128;
const GANG_HEADER_SIZE: usize = 512;
const MAX_GANG_DEPTH: u32 = 8;
/// Decoded blocks kept around, in bytes.
const CACHE_BYTES: usize = 96 << 20;

const OT_DNODE: u8 = 10;
const OT_OBJSET: u8 = 11;

/// Whether blocks of DMU object type `ot` are encrypted in an encrypted
/// dataset.
pub(crate) fn ot_encrypted(ot: u8) -> bool {
    if ot & 0x80 != 0 {
        return ot & 0x20 != 0;
    }
    matches!(
        ot,
        9 | 10 | 18 | 19 | 20 | 22 | 23 | 25 | 26 | 33 | 34 | 35 | 39 | 40 | 44..=47 | 49
    )
}

pub(crate) struct Dva {
    pub vdev: u64,
    /// Byte offset inside the top-level vdev.
    pub offset: u64,
    pub gang: bool,
}

/// A 128-byte block pointer, decoded to host-order words.
#[derive(Clone, Copy)]
pub(crate) struct Bp {
    w: [u64; 16],
}

impl Bp {
    pub fn parse(buf: &[u8], en: En) -> Result<Bp> {
        let raw = buf
            .get(..BP_SIZE)
            .ok_or_else(|| bad("truncated block pointer"))?;
        let mut w = [0u64; 16];
        for (o, c) in w.iter_mut().zip(raw.chunks_exact(8)) {
            *o = en.w64(c);
        }
        Ok(Bp { w })
    }
    pub fn word(&self, i: usize) -> u64 {
        self.w[i & 15]
    }
    fn prop(&self) -> u64 {
        self.w[6]
    }
    pub fn embedded(&self) -> bool {
        self.prop() >> 39 & 1 != 0
    }
    pub fn is_hole(&self) -> bool {
        !self.embedded() && self.w[0] == 0 && self.w[1] == 0
    }
    pub fn level(&self) -> u8 {
        (self.prop() >> 56 & 0x1f) as u8
    }
    pub fn typ(&self) -> u8 {
        (self.prop() >> 48 & 0xff) as u8
    }
    fn checksum(&self) -> u8 {
        (self.prop() >> 40 & 0xff) as u8
    }
    fn compression(&self) -> u8 {
        (self.prop() >> 32 & 0x7f) as u8
    }
    pub fn uses_crypt(&self) -> bool {
        !self.embedded() && self.prop() >> 61 & 1 != 0
    }
    /// Byte order of the block this pointer leads to.
    pub fn data_en(&self) -> En {
        if self.prop() >> 63 != 0 {
            En::Le
        } else {
            En::Be
        }
    }
    pub fn lsize(&self) -> usize {
        if self.embedded() {
            (self.prop() & 0x1ff_ffff) as usize + 1
        } else {
            ((self.prop() & 0xffff) as usize + 1) << 9
        }
    }
    fn psize(&self) -> usize {
        if self.embedded() {
            (self.prop() >> 25 & 0x7f) as usize + 1
        } else {
            ((self.prop() >> 16 & 0xffff) as usize + 1) << 9
        }
    }
    fn phys_birth(&self) -> u64 {
        if self.w[9] != 0 {
            self.w[9]
        } else {
            self.w[10]
        }
    }
    /// Objects (or, for data, blocks) below this pointer.
    pub fn fill(&self) -> u64 {
        if self.embedded() {
            1
        } else if self.uses_crypt() {
            self.w[11] & 0xffff_ffff
        } else {
            self.w[11]
        }
    }
    fn dva(&self, i: usize) -> Option<Dva> {
        let (a, b) = (self.w[2 * i], self.w[2 * i + 1]);
        if a == 0 && b == 0 {
            return None;
        }
        Some(Dva {
            vdev: a >> 32 & 0xff_ffff,
            offset: (b & !(1 << 63)).checked_mul(512)?,
            gang: b >> 63 != 0,
        })
    }
}

pub(crate) struct Pool {
    /// Devices beyond the one passed to every call; slot `i + 1`.
    pub members: Vec<Box<dyn BlockDevice>>,
    pub tops: HashMap<u64, Vdev>,
    /// `org.illumos:checksum_salt` from the MOS.
    pub salt: Option<[u8; 32]>,
    /// Check block checksums (off only for salvage reads).
    pub verify: bool,
    cache: HashMap<(u64, u64, u64), Arc<Vec<u8>>>,
    cache_bytes: usize,
}

impl Pool {
    pub fn new(members: Vec<Box<dyn BlockDevice>>, tops: HashMap<u64, Vdev>) -> Pool {
        Pool {
            members,
            tops,
            salt: None,
            verify: true,
            cache: HashMap::new(),
            cache_bytes: 0,
        }
    }

    fn read_dva(
        &mut self,
        dev: &mut dyn BlockDevice,
        dva: &Dva,
        size: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<Vec<u8>> {
        let top = self
            .tops
            .get(&dva.vdev)
            .ok_or_else(|| missing_top(dva.vdev))?;
        let mut devs = Devs {
            primary: dev,
            members: &mut self.members,
        };
        vdev::read(top, &mut devs, dva.offset, size, verify)
    }

    /// Read a gang block: a header of up to three pointers to the pieces.
    fn read_gang(
        &mut self,
        dev: &mut dyn BlockDevice,
        bp: &Bp,
        dva: &Dva,
        depth: u32,
    ) -> Result<Vec<u8>> {
        if depth >= MAX_GANG_DEPTH {
            return Err(bad("gang blocks nested too deep"));
        }
        let id = bp
            .dva(0)
            .ok_or_else(|| bad("gang block without identity"))?;
        let verifier = [id.vdev, id.offset, bp.phys_birth(), 0];
        let mut en = En::Le;
        let header = self.read_dva(dev, dva, GANG_HEADER_SIZE, &mut |d| match vdev::eck_verify(
            d, verifier,
        ) {
            Some(e) => {
                en = e;
                true
            }
            None => false,
        })?;
        let want = bp.psize();
        let mut out = Vec::new();
        for i in 0..3 {
            let child = Bp::parse(&header[i * BP_SIZE..], en)?;
            if child.is_hole() {
                continue;
            }
            if child.embedded() || !compress::is_raw(child.compression()) {
                return Err(bad("malformed gang member"));
            }
            let piece = self.read_physical(dev, &child, depth + 1)?;
            if out.len() + piece.len() > want {
                return Err(bad("gang members exceed the block size"));
            }
            out.extend_from_slice(&piece);
        }
        if out.len() != want {
            return Err(bad("gang members do not add up to the block size"));
        }
        Ok(out)
    }

    /// Read and checksum-verify the on-disk bytes of `bp`, trying each
    /// ditto copy in turn.
    fn read_physical(&mut self, dev: &mut dyn BlockDevice, bp: &Bp, depth: u32) -> Result<Vec<u8>> {
        let psize = bp.psize();
        if psize > MAX_BLOCK {
            return Err(bad("block larger than 16 MiB"));
        }
        let kind = bp.checksum();
        cksum::check_kind(kind)?;
        let salt = self.salt;
        if cksum::salted(kind) && salt.is_none() {
            return Err(bad("salted checksum used by pool metadata"));
        }
        let en = bp.data_en();
        let expect = [bp.w[12], bp.w[13], bp.w[14], bp.w[15]];
        // In encrypted datasets the last two words hold the MAC instead.
        let half = bp.uses_crypt() && bp.typ() != OT_OBJSET;
        let check = self.verify;
        let mut verify = |d: &[u8]| match cksum::compute(kind, d, en, salt.as_ref()) {
            _ if !check => true,
            // A weak checksum is folded before it is truncated.
            Ok(Some(got)) if half && cksum::weak(kind) => {
                got[0] ^ got[2] == expect[0] && got[1] ^ got[3] == expect[1]
            }
            Ok(Some(got)) if half => got[..2] == expect[..2],
            Ok(Some(got)) => got == expect,
            Ok(None) => true,
            Err(_) => false,
        };
        // The third DVA of an encrypted pointer carries the salt and IV.
        let copies = if bp.uses_crypt() { 2 } else { 3 };
        let mut last = bad("block pointer without a DVA");
        for i in 0..copies {
            let Some(dva) = bp.dva(i) else {
                continue;
            };
            let got = if dva.gang {
                self.read_gang(dev, bp, &dva, depth).and_then(|d| {
                    if verify(&d) {
                        Ok(d)
                    } else {
                        Err(bad("gang block failed its checksum"))
                    }
                })
            } else {
                self.read_dva(dev, &dva, psize, &mut verify)
            };
            match got {
                Ok(d) => return Ok(d),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn read_embedded(bp: &Bp) -> Result<Vec<u8>> {
        let etype = bp.checksum();
        if etype != 0 {
            return Err(Error::Unsupported(format!(
                "zfs: embedded block pointer of type {etype} (redacted datasets are not read)"
            )));
        }
        let (lsize, psize) = (bp.lsize(), bp.psize());
        if lsize > MAX_BLOCK || psize > 112 {
            return Err(bad("oversized embedded block"));
        }
        let mut payload = Vec::with_capacity(112);
        for (i, w) in bp.w.iter().enumerate() {
            if i != 6 && i != 10 {
                payload.extend_from_slice(&w.to_le_bytes());
            }
        }
        compress::decompress(bp.compression(), &payload[..psize], lsize)
    }

    /// Read the logical contents of the block `bp` points to. Holes are the
    /// caller's business.
    pub fn read_bp(
        &mut self,
        dev: &mut dyn BlockDevice,
        bp: &Bp,
        key: Option<&DsKey>,
    ) -> Result<Arc<Vec<u8>>> {
        if bp.embedded() {
            return Ok(Arc::new(Self::read_embedded(bp)?));
        }
        if bp.is_hole() {
            return Err(bad("read through a hole"));
        }
        let id = (bp.w[0], bp.w[1], bp.w[10]);
        if let Some(hit) = self.cache.get(&id) {
            return Ok(hit.clone());
        }
        let lsize = bp.lsize();
        if lsize > MAX_BLOCK {
            return Err(bad("block larger than 16 MiB"));
        }
        let kind = bp.compression();
        let mut raw = self.read_physical(dev, bp, 0)?;
        if bp.uses_crypt() && bp.level() == 0 && ot_encrypted(bp.typ()) {
            let key = key.ok_or_else(|| {
                Error::InvalidArgument("zfs: block is encrypted and no key is loaded".into())
            })?;
            if bp.typ() == OT_DNODE && !compress::is_raw(kind) {
                return Err(bad("compressed encrypted dnode block"));
            }
            key.decrypt(bp, &mut raw)?;
        }
        let out = if compress::is_raw(kind) && raw.len() == lsize {
            raw
        } else {
            compress::decompress(kind, &raw, lsize)?
        };
        let out = Arc::new(out);
        if self.cache_bytes + out.len() > CACHE_BYTES {
            self.cache.clear();
            self.cache_bytes = 0;
        }
        self.cache_bytes += out.len();
        self.cache.insert(id, out.clone());
        Ok(out)
    }

    /// Data block `blkid` of `dn`; `None` for a hole.
    pub fn block(
        &mut self,
        dev: &mut dyn BlockDevice,
        dn: &Dnode,
        blkid: u64,
        key: Option<&DsKey>,
    ) -> Result<Option<Blk>> {
        if blkid > dn.maxblkid || dn.nlevels == 0 {
            return Ok(None);
        }
        let epbs = u32::from(dn.indshift) - 7;
        let mut level = u32::from(dn.nlevels) - 1;
        let top = blkid.checked_shr(level * epbs).unwrap_or(0);
        let Some(mut bp) = usize::try_from(top)
            .ok()
            .and_then(|i| dn.bps.get(i))
            .copied()
        else {
            return Ok(None);
        };
        loop {
            if bp.is_hole() {
                return Ok(None);
            }
            if u32::from(bp.level()) != level {
                return Err(bad("block pointer at the wrong tree level"));
            }
            let data = self.read_bp(dev, &bp, key)?;
            if level == 0 {
                return Ok(Some(Blk {
                    data,
                    en: bp.data_en(),
                }));
            }
            level -= 1;
            let idx = (blkid.checked_shr(level * epbs).unwrap_or(0) & ((1 << epbs) - 1)) as usize;
            let at = idx * BP_SIZE;
            let raw = data
                .get(at..at + BP_SIZE)
                .ok_or_else(|| bad("indirect block too small"))?;
            bp = Bp::parse(raw, bp.data_en())?;
        }
    }

    /// Fill `buf` with object bytes from `offset`; holes read as zeros.
    pub fn read_obj(
        &mut self,
        dev: &mut dyn BlockDevice,
        dn: &Dnode,
        key: Option<&DsKey>,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        buf.fill(0);
        let bs = u64::from(dn.datablksz);
        if bs == 0 {
            return Ok(());
        }
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset
                .checked_add(done as u64)
                .ok_or_else(|| bad("object offset overflow"))?;
            let within = (pos % bs) as usize;
            let take = (bs as usize - within).min(buf.len() - done);
            if let Some(blk) = self.block(dev, dn, pos / bs, key)?
                && let Some(src) = blk.data.get(within..)
            {
                let n = take.min(src.len());
                buf[done..done + n].copy_from_slice(&src[..n]);
            }
            done += take;
        }
        Ok(())
    }

    pub fn objset(
        &mut self,
        dev: &mut dyn BlockDevice,
        bp: &Bp,
        key: Option<Arc<DsKey>>,
    ) -> Result<Objset> {
        if bp.is_hole() {
            return Err(bad("object set without a root block"));
        }
        let data = self.read_bp(dev, bp, None)?;
        let en = bp.data_en();
        let meta = Dnode::parse(data.get(..512).ok_or_else(|| bad("short object set"))?, en)?;
        Ok(Objset {
            meta,
            kind: en.u64(&data, 704)?,
            key,
            objects: bp.fill(),
        })
    }

    /// Dnode of object `obj` in `os`.
    pub fn dnode(&mut self, dev: &mut dyn BlockDevice, os: &Objset, obj: u64) -> Result<Dnode> {
        let bs = u64::from(os.meta.datablksz);
        let offset = obj
            .checked_mul(512)
            .filter(|_| bs >= 512)
            .ok_or_else(|| bad("object number out of range"))?;
        let block = self
            .block(dev, &os.meta, offset / bs, os.key.as_deref())?
            .ok_or_else(|| bad(&format!("object {obj} is not allocated")))?;
        let raw = block
            .data
            .get((offset % bs) as usize..)
            .ok_or_else(|| bad("short dnode block"))?;
        let dn = Dnode::parse(raw, block.en)?;
        if dn.typ == 0 {
            return Err(bad(&format!("object {obj} is not allocated")));
        }
        Ok(dn)
    }
}

fn missing_top(id: u64) -> Error {
    Error::InvalidArgument(format!(
        "zfs: top-level vdev {id} is not among the supplied devices"
    ))
}

/// A data block and the byte order its pointer declares.
pub(crate) struct Blk {
    pub data: Arc<Vec<u8>>,
    pub en: En,
}

/// An on-disk dnode.
#[derive(Clone)]
pub(crate) struct Dnode {
    pub typ: u8,
    pub bonustype: u8,
    indshift: u8,
    nlevels: u8,
    /// Data block size in bytes.
    pub datablksz: u32,
    pub maxblkid: u64,
    /// Bytes allocated on disk.
    pub used: u64,
    bps: Vec<Bp>,
    pub bonus: Vec<u8>,
    pub spill: Option<Bp>,
    pub en: En,
}

impl Dnode {
    /// Parse the dnode at the start of `buf` (which may run on past it).
    pub fn parse(buf: &[u8], en: En) -> Result<Dnode> {
        const FLAG_USED_BYTES: u8 = 1;
        const FLAG_SPILL: u8 = 4;
        let head = buf.get(..64).ok_or_else(|| bad("truncated dnode"))?;
        let total = (usize::from(head[12]) + 1) * 512;
        let whole = buf.get(..total).ok_or_else(|| bad("truncated dnode"))?;
        let typ = head[0];
        let nblkptr = usize::from(head[3]);
        let flags = head[7];
        let mut dn = Dnode {
            typ,
            bonustype: head[4],
            indshift: head[1],
            nlevels: head[2],
            datablksz: u32::from(en.w16(&head[8..])) << 9,
            maxblkid: en.w64(&head[16..]),
            used: en.w64(&head[24..]),
            bps: Vec::new(),
            bonus: Vec::new(),
            spill: None,
            en,
        };
        if typ == 0 {
            // A free slot has no block tree to walk.
            dn.nlevels = 0;
            return Ok(dn);
        }
        if flags & FLAG_USED_BYTES == 0 {
            dn.used = dn.used.saturating_mul(512);
        }
        if !(1..=3).contains(&nblkptr) {
            return Err(bad("dnode with an impossible block pointer count"));
        }
        if dn.nlevels > 1 && !(10..=24).contains(&dn.indshift) {
            return Err(bad("dnode with an impossible indirect block size"));
        }
        if dn.nlevels > 10 {
            return Err(bad("dnode with too many indirection levels"));
        }
        dn.indshift = dn.indshift.clamp(10, 24);
        for i in 0..nblkptr {
            dn.bps.push(Bp::parse(&whole[64 + i * BP_SIZE..], en)?);
        }
        let start = 64 + nblkptr * BP_SIZE;
        let mut end = total;
        if flags & FLAG_SPILL != 0 {
            end = total - BP_SIZE;
            let spill = Bp::parse(&whole[end..], en)?;
            if !spill.is_hole() {
                dn.spill = Some(spill);
            }
        }
        let bonuslen = usize::from(en.w16(&head[10..]));
        if start + bonuslen > end {
            return Err(bad("dnode bonus overruns the dnode"));
        }
        dn.bonus = whole[start..start + bonuslen].to_vec();
        Ok(dn)
    }
}

/// An object set: a dataset's (or the pool's) collection of objects.
pub(crate) struct Objset {
    pub meta: Dnode,
    /// `DMU_OST_*`: 1 meta, 2 ZPL filesystem, 3 zvol.
    pub kind: u64,
    pub key: Option<Arc<DsKey>>,
    /// Allocated objects, from the root pointer's fill count.
    pub objects: u64,
}
