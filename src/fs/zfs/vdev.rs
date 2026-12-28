//! Vdev labels, uberblocks and the vdev tree: leaf, mirror and RAID-Z
//! reads, including RAID-Z parity reconstruction.

use super::nvlist::{self, NvList};
use super::{En, bad, cksum};
use crate::block::BlockDevice;
use crate::{Error, Result};

const LABEL_SIZE: u64 = 256 * 1024;
const PHYS_OFFSET: u64 = 16 * 1024;
const PHYS_SIZE: usize = 112 * 1024;
const RING_OFFSET: u64 = 128 * 1024;
const RING_SIZE: usize = 128 * 1024;
/// Data starts after the two front labels and the boot block.
const DATA_START: u64 = 4 * 1024 * 1024;
const ECK_MAGIC: u64 = 0x0210_da7a_b10c_7a11;
const ECK_SIZE: usize = 40;
const UB_MAGIC: u64 = 0x00ba_b10c;

/// Byte offsets of the four labels on a device of `size` bytes.
fn label_offsets(size: u64) -> Option<[u64; 4]> {
    let aligned = size & !(LABEL_SIZE - 1);
    if aligned < 4 * LABEL_SIZE {
        return None;
    }
    Some([
        0,
        LABEL_SIZE,
        aligned - 2 * LABEL_SIZE,
        aligned - LABEL_SIZE,
    ])
}

/// Check the embedded (label-style) checksum that closes `buf`, which was
/// read with the given verifier. Returns the buffer's byte order.
pub(crate) fn eck_verify(buf: &[u8], verifier: [u64; 4]) -> Option<En> {
    let at = buf.len().checked_sub(ECK_SIZE)?;
    let en = [En::Le, En::Be]
        .into_iter()
        .find(|e| e.w64(&buf[at..]) == ECK_MAGIC)?;
    let mut expect = [0u64; 4];
    for (i, w) in expect.iter_mut().enumerate() {
        *w = en.w64(&buf[at + 8 + i * 8..]);
    }
    let mut copy = buf.to_vec();
    for (i, v) in verifier.iter().enumerate() {
        en.put64(&mut copy[at + 8 + i * 8..], *v);
    }
    let got = cksum::compute(cksum::LABEL, &copy, en, None).ok()??;
    (got == expect).then_some(en)
}

pub(crate) struct Label {
    pub nv: NvList,
    /// Offset of this label on its device.
    pub offset: u64,
}

/// Read every label of `dev` whose checksum and nvlist are sound.
pub(crate) fn read_labels(dev: &mut dyn BlockDevice) -> Vec<Label> {
    let mut out = Vec::new();
    let Some(offsets) = label_offsets(dev.total_size()) else {
        return out;
    };
    let mut buf = vec![0u8; PHYS_SIZE];
    for offset in offsets {
        let at = offset + PHYS_OFFSET;
        if dev.read_at(at, &mut buf).is_err() || eck_verify(&buf, [at, 0, 0, 0]).is_none() {
            continue;
        }
        if let Ok(nv) = nvlist::parse(&buf) {
            out.push(Label { nv, offset });
        }
    }
    out
}

/// Cheap signature test: a label whose nvlist header and trailer magic are
/// in place and whose nvlist names a pool.
pub(crate) fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let Some(offsets) = label_offsets(dev.total_size()) else {
        return Ok(false);
    };
    let mut head = [0u8; 4];
    let mut tail = [0u8; 8];
    for offset in offsets {
        let at = offset + PHYS_OFFSET;
        if dev.read_at(at, &mut head).is_err()
            || dev
                .read_at(at + (PHYS_SIZE - ECK_SIZE) as u64, &mut tail)
                .is_err()
        {
            continue;
        }
        if head[0] != 1 || head[1] > 1 || head[2] != 0 || head[3] != 0 {
            continue;
        }
        if En::Le.w64(&tail) != ECK_MAGIC && En::Be.w64(&tail) != ECK_MAGIC {
            continue;
        }
        let mut buf = vec![0u8; PHYS_SIZE];
        if dev.read_at(at, &mut buf).is_err() {
            continue;
        }
        if let Ok(nv) = nvlist::parse(&buf)
            && (nv.u64("pool_guid").is_some() || nv.u64("guid").is_some())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone)]
pub(crate) struct Uberblock {
    pub txg: u64,
    pub timestamp: u64,
    pub version: u64,
    pub en: En,
    pub rootbp: [u8; 128],
}

/// Collect every valid uberblock in the rings of the given labels.
pub(crate) fn read_uberblocks(
    dev: &mut dyn BlockDevice,
    labels: &[Label],
    ashift: u32,
    out: &mut Vec<Uberblock>,
) {
    let slot = 1usize << ashift.clamp(10, 13);
    let mut ring = vec![0u8; RING_SIZE];
    for label in labels {
        let base = label.offset + RING_OFFSET;
        if dev.read_at(base, &mut ring).is_err() {
            continue;
        }
        for (i, raw) in ring.chunks_exact(slot).enumerate() {
            let Some(en) = [En::Le, En::Be]
                .into_iter()
                .find(|e| e.w64(raw) == UB_MAGIC)
            else {
                continue;
            };
            if eck_verify(raw, [base + (i * slot) as u64, 0, 0, 0]) != Some(en) {
                continue;
            }
            let mut rootbp = [0u8; 128];
            rootbp.copy_from_slice(&raw[40..168]);
            out.push(Uberblock {
                version: en.w64(&raw[8..]),
                txg: en.w64(&raw[16..]),
                timestamp: en.w64(&raw[32..]),
                en,
                rootbp,
            });
        }
    }
}

pub(crate) enum Kind {
    /// A disk or file; `slot` indexes the opened devices.
    Leaf {
        slot: Option<usize>,
    },
    /// mirror, replacing, spare: every child holds the same bytes.
    Mirror,
    Raidz {
        nparity: usize,
    },
    /// A hole or a vdev whose type this reader does not implement.
    Unreadable(String),
}

pub(crate) struct Vdev {
    pub kind: Kind,
    pub guid: u64,
    pub ashift: u32,
    pub asize: u64,
    pub is_log: bool,
    pub children: Vec<Vdev>,
}

/// Limits on a vdev tree taken from a label.
const MAX_CHILDREN: usize = 1024;
const MAX_VDEV_DEPTH: u32 = 8;

impl Vdev {
    /// Build from a label's `vdev_tree`; `slot_of` maps a leaf guid to an
    /// opened device.
    pub fn from_nv(
        nv: &NvList,
        slot_of: &dyn Fn(u64) -> Option<usize>,
        parent_ashift: u32,
        depth: u32,
    ) -> Result<Vdev> {
        if depth > MAX_VDEV_DEPTH {
            return Err(bad("vdev tree nested too deep"));
        }
        let ty = nv.str("type").ok_or_else(|| bad("vdev without a type"))?;
        let guid = nv.u64("guid").unwrap_or(0);
        let ashift = match nv.u64("ashift") {
            Some(a) if (9..=16).contains(&a) => a as u32,
            Some(a) => return Err(bad(&format!("vdev ashift {a}"))),
            None => parent_ashift,
        };
        let kids = nv.lists("children");
        if kids.len() > MAX_CHILDREN {
            return Err(bad("vdev with too many children"));
        }
        let children = kids
            .iter()
            .map(|c| Vdev::from_nv(c, slot_of, ashift, depth + 1))
            .collect::<Result<Vec<_>>>()?;
        let kind = match ty {
            "disk" | "file" => Kind::Leaf {
                slot: slot_of(guid),
            },
            "mirror" | "replacing" | "spare" => Kind::Mirror,
            "raidz" => {
                let nparity = nv.u64("nparity").unwrap_or(1) as usize;
                if !(1..=3).contains(&nparity) || children.len() <= nparity {
                    return Err(bad("raidz vdev with impossible geometry"));
                }
                if nv.get("raidz_expanding").is_some() || nv.u64("raidz_expand_txgs").is_some() {
                    return Err(Error::Unsupported(
                        "zfs: RAID-Z vdev reshaped by raidz expansion \
                         (feature org.openzfs:raidz_expansion)"
                            .into(),
                    ));
                }
                Kind::Raidz { nparity }
            }
            other => Kind::Unreadable(other.to_string()),
        };
        Ok(Vdev {
            kind,
            guid,
            ashift,
            asize: nv.u64("asize").unwrap_or(0),
            is_log: nv.u64("is_log").unwrap_or(0) != 0,
            children,
        })
    }

    /// Whether every leaf needed to read this vdev without parity is open.
    pub fn missing_leaves(&self, out: &mut Vec<u64>) {
        match &self.kind {
            Kind::Leaf { slot: None } => out.push(self.guid),
            Kind::Leaf { .. } | Kind::Unreadable(_) => {}
            _ => self.children.iter().for_each(|c| c.missing_leaves(out)),
        }
    }
}

/// The opened devices: the one handed to every call plus the members the
/// pool owns.
pub(crate) struct Devs<'a> {
    pub primary: &'a mut dyn BlockDevice,
    pub members: &'a mut [Box<dyn BlockDevice>],
}

impl Devs<'_> {
    pub fn get(&mut self, slot: usize) -> Result<&mut dyn BlockDevice> {
        if slot == 0 {
            return Ok(&mut *self.primary);
        }
        match self.members.get_mut(slot - 1) {
            Some(d) => Ok(d.as_mut()),
            None => Err(bad("vdev refers to an unopened device")),
        }
    }
}

fn unreadable(v: &Vdev, ty: &str) -> Error {
    match ty {
        "draid" => {
            Error::Unsupported("zfs: dRAID vdevs are not read (feature org.openzfs:draid)".into())
        }
        "indirect" => Error::Unsupported(
            "zfs: block on a removed (indirect) vdev; device removal mappings are not read \
             (feature com.delphix:device_removal)"
                .into(),
        ),
        "hole" | "missing" => bad(&format!("block on absent vdev {:#x}", v.guid)),
        other => Error::Unsupported(format!("zfs: vdev type `{other}` is not read")),
    }
}

/// Read `size` bytes at vdev-relative `offset`, accepting the first copy
/// `verify` approves of.
pub(crate) fn read(
    v: &Vdev,
    devs: &mut Devs<'_>,
    offset: u64,
    size: usize,
    verify: &mut dyn FnMut(&[u8]) -> bool,
) -> Result<Vec<u8>> {
    match &v.kind {
        Kind::Leaf { slot: None } => Err(Error::InvalidArgument(format!(
            "zfs: pool member with guid {} was not supplied",
            v.guid
        ))),
        Kind::Leaf { slot: Some(slot) } => {
            let at = offset
                .checked_add(DATA_START)
                .ok_or_else(|| bad("block offset overflow"))?;
            let mut buf = vec![0u8; size];
            devs.get(*slot)?.read_at(at, &mut buf)?;
            if verify(&buf) {
                Ok(buf)
            } else {
                Err(bad(&format!("checksum mismatch at offset {offset:#x}")))
            }
        }
        Kind::Mirror => {
            let mut last = bad("mirror without children");
            for child in &v.children {
                match read(child, devs, offset, size, verify) {
                    Ok(buf) => return Ok(buf),
                    Err(e) => last = e,
                }
            }
            Err(last)
        }
        Kind::Raidz { nparity } => raidz_read(v, *nparity, devs, offset, size, verify),
        Kind::Unreadable(ty) => Err(unreadable(v, ty)),
    }
}

// ───────────────────────────── RAID-Z ─────────────────────────────

const fn gf_tables() -> ([u8; 256], [u8; 512]) {
    let mut log = [0u8; 256];
    let mut exp = [0u8; 512];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    (log, exp)
}
const GF: ([u8; 256], [u8; 512]) = gf_tables();

fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.1[usize::from(GF.0[usize::from(a)]) + usize::from(GF.0[usize::from(b)])]
    }
}

fn gf_inv(a: u8) -> u8 {
    GF.1[255 - usize::from(GF.0[usize::from(a)])]
}

/// `gen^e` for the parity generators 1, 2 and 4.
fn gf_pow(parity: usize, e: usize) -> u8 {
    GF.1[(parity * e) % 255]
}

/// Invert a k×k matrix over GF(2⁸); `None` when singular.
fn gf_invert(mut m: Vec<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let k = m.len();
    let mut inv: Vec<Vec<u8>> = (0..k)
        .map(|i| (0..k).map(|j| u8::from(i == j)).collect())
        .collect();
    for col in 0..k {
        let pivot = (col..k).find(|&r| m[r][col] != 0)?;
        m.swap(col, pivot);
        inv.swap(col, pivot);
        let scale = gf_inv(m[col][col]);
        for j in 0..k {
            m[col][j] = gf_mul(m[col][j], scale);
            inv[col][j] = gf_mul(inv[col][j], scale);
        }
        for r in 0..k {
            let f = m[r][col];
            if r == col || f == 0 {
                continue;
            }
            for j in 0..k {
                m[r][j] ^= gf_mul(f, m[col][j]);
                inv[r][j] ^= gf_mul(f, inv[col][j]);
            }
        }
    }
    Some(inv)
}

struct Column {
    child: usize,
    offset: u64,
    size: usize,
    /// `None` until read; `Err` content is dropped, only failure is kept.
    data: Option<Vec<u8>>,
    failed: bool,
}

/// Rebuild the data columns in `targets` (indices into `data`) from the
/// parity columns in `rows` (indices into `parity`).
fn reconstruct(
    parity: &[Column],
    data: &[Column],
    targets: &[usize],
    rows: &[usize],
) -> Option<Vec<Vec<u8>>> {
    let nd = data.len();
    let coef = |row: usize, i: usize| gf_pow(row, nd - 1 - i);
    let matrix = rows
        .iter()
        .map(|&r| targets.iter().map(|&t| coef(r, t)).collect())
        .collect();
    let inv = gf_invert(matrix)?;
    let mut syndromes = Vec::with_capacity(rows.len());
    for &r in rows {
        let mut s = parity[r].data.clone()?;
        for (i, col) in data.iter().enumerate() {
            if targets.contains(&i) {
                continue;
            }
            let c = coef(r, i);
            for (x, &b) in s.iter_mut().zip(col.data.as_ref()?) {
                *x ^= gf_mul(c, b);
            }
        }
        syndromes.push(s);
    }
    let mut out = Vec::with_capacity(targets.len());
    for (b, &t) in targets.iter().enumerate() {
        let mut col = vec![0u8; data[t].size];
        for (a, s) in syndromes.iter().enumerate() {
            let c = inv[b][a];
            for (x, &y) in col.iter_mut().zip(s) {
                *x ^= gf_mul(c, y);
            }
        }
        out.push(col);
    }
    Some(out)
}

/// All `k`-subsets of `0..n` in lexicographic order, at most `limit`.
fn subsets(n: usize, k: usize, limit: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    if k == 0 || k > n {
        return out;
    }
    let mut idx: Vec<usize> = (0..k).collect();
    loop {
        out.push(idx.clone());
        if out.len() >= limit {
            return out;
        }
        let Some(i) = (0..k).rev().find(|&i| idx[i] < n - k + i) else {
            return out;
        };
        idx[i] += 1;
        for j in i + 1..k {
            idx[j] = idx[j - 1] + 1;
        }
    }
}

/// Most reconstruction attempts made for one block.
const MAX_ATTEMPTS: usize = 128;

fn raidz_read(
    v: &Vdev,
    nparity: usize,
    devs: &mut Devs<'_>,
    offset: u64,
    size: usize,
    verify: &mut dyn FnMut(&[u8]) -> bool,
) -> Result<Vec<u8>> {
    let n = v.children.len() as u64;
    let np = nparity as u64;
    let unit = 1u64 << v.ashift;
    let b = offset >> v.ashift;
    let s = (size as u64).div_ceil(unit);
    if s == 0 {
        return Err(bad("empty raidz read"));
    }
    let f = b % n;
    let o = (b / n) << v.ashift;
    let q = s / (n - np);
    let r = s - q * (n - np);
    let bc = if r == 0 { 0 } else { r + np };
    let acols = if q == 0 { bc } else { n };

    let mut cols = Vec::with_capacity(acols as usize);
    for c in 0..acols {
        let mut child = f + c;
        let mut coff = o;
        if child >= n {
            child -= n;
            coff += unit;
        }
        let sectors = if c < bc { q + 1 } else { q };
        cols.push(Column {
            child: child as usize,
            offset: coff,
            size: (sectors * unit) as usize,
            data: None,
            failed: false,
        });
    }
    // Single-parity vdevs alternate the parity column to spread the load.
    if nparity == 1 && offset & (1 << 20) != 0 && cols.len() > 1 {
        let (c0, c1) = (cols[0].child, cols[1].child);
        let (o0, o1) = (cols[0].offset, cols[1].offset);
        cols[0].child = c1;
        cols[0].offset = o1;
        cols[1].child = c0;
        cols[1].offset = o0;
    }
    if cols.len() <= nparity {
        return Err(bad("raidz block without data columns"));
    }
    let mut data = cols.split_off(nparity);
    let mut parity = cols;

    let fetch = |col: &mut Column, devs: &mut Devs<'_>| {
        if col.data.is_some() || col.failed {
            return;
        }
        match v.children.get(col.child) {
            Some(child) => match read(child, devs, col.offset, col.size, &mut |_| true) {
                Ok(buf) => col.data = Some(buf),
                Err(_) => col.failed = true,
            },
            None => col.failed = true,
        }
    };
    let assemble = |data: &[Column], patch: &[(usize, &Vec<u8>)]| -> Vec<u8> {
        let mut out = Vec::with_capacity(size + unit as usize);
        for (i, col) in data.iter().enumerate() {
            match patch.iter().find(|(t, _)| *t == i) {
                Some((_, buf)) => out.extend_from_slice(buf),
                None => out.extend_from_slice(col.data.as_deref().unwrap_or(&[])),
            }
        }
        out.truncate(size);
        out
    };

    for col in &mut data {
        fetch(col, devs);
    }
    let lost: Vec<usize> = (0..data.len()).filter(|&i| data[i].failed).collect();
    if lost.is_empty() {
        let out = assemble(&data, &[]);
        if out.len() == size && verify(&out) {
            return Ok(out);
        }
    }
    for col in &mut parity {
        fetch(col, devs);
    }
    let good_parity: Vec<usize> = (0..parity.len()).filter(|&i| !parity[i].failed).collect();
    if lost.len() > good_parity.len() {
        return Err(Error::InvalidArgument(format!(
            "zfs: raidz{nparity} vdev {} is missing too many members to read",
            v.guid
        )));
    }
    // Columns that read fine but may hold bad data are tried as extra
    // unknowns, fewest first.
    let suspects: Vec<usize> = (0..data.len()).filter(|i| !lost.contains(i)).collect();
    let mut attempts = 0usize;
    for extra in 0..=good_parity.len() - lost.len() {
        let picks = if extra == 0 {
            vec![Vec::new()]
        } else {
            subsets(suspects.len(), extra, MAX_ATTEMPTS)
        };
        for pick in picks {
            let mut targets = lost.clone();
            targets.extend(pick.iter().map(|&i| suspects[i]));
            if targets.is_empty() {
                continue;
            }
            targets.sort_unstable();
            for rows in subsets(good_parity.len(), targets.len(), 8) {
                attempts += 1;
                if attempts > MAX_ATTEMPTS {
                    return Err(bad("raidz block could not be reconstructed"));
                }
                let rows: Vec<usize> = rows.iter().map(|&i| good_parity[i]).collect();
                let Some(rebuilt) = reconstruct(&parity, &data, &targets, &rows) else {
                    continue;
                };
                let patch: Vec<(usize, &Vec<u8>)> =
                    targets.iter().copied().zip(rebuilt.iter()).collect();
                let out = assemble(&data, &patch);
                if out.len() == size && verify(&out) {
                    return Ok(out);
                }
            }
        }
    }
    Err(bad(&format!(
        "raidz block at offset {offset:#x} failed its checksum"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_field() {
        assert_eq!(gf_mul(2, 0x80), 0x1d);
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1);
        }
        assert_eq!(gf_pow(1, 3), 8);
        assert_eq!(gf_pow(2, 2), 16);
    }

    #[test]
    fn reconstruct_three() {
        let nd = 5usize;
        let len = 16usize;
        let data: Vec<Vec<u8>> = (0..nd)
            .map(|i| (0..len).map(|x| (i * 37 + x * 11 + 5) as u8).collect())
            .collect();
        let col = |d: Vec<u8>| Column {
            child: 0,
            offset: 0,
            size: d.len(),
            data: Some(d),
            failed: false,
        };
        let parity: Vec<Column> = (0..3)
            .map(|p| {
                let mut out = vec![0u8; len];
                for (i, d) in data.iter().enumerate() {
                    for (o, &b) in out.iter_mut().zip(d) {
                        *o ^= gf_mul(gf_pow(p, nd - 1 - i), b);
                    }
                }
                col(out)
            })
            .collect();
        let mut cols: Vec<Column> = data.iter().cloned().map(col).collect();
        for t in [0usize, 2, 4] {
            cols[t].data = None;
        }
        let got = reconstruct(&parity, &cols, &[0, 2, 4], &[0, 1, 2]).unwrap();
        assert_eq!(got, vec![data[0].clone(), data[2].clone(), data[4].clone()]);
        assert_eq!(subsets(4, 2, 100).len(), 6);
    }
}
