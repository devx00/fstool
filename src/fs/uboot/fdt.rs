//! Flattened device tree (FDT/DTB) parser for FIT images and U-Boot
//! control device trees.
//!
//! ```text
//! header   magic d00dfeed | totalsize | off_dt_struct | off_dt_strings |
//!          off_mem_rsvmap | version | last_comp_version |
//!          boot_cpuid_phys (v2+) | size_dt_strings (v3+) | size_dt_struct (v17+)
//! struct   BEGIN_NODE name\0 pad4 | PROP len nameoff value pad4 | NOP |
//!          END_NODE | END
//! ```
//!
//! Every field is big-endian. Versions 1 to 3 store the full path as the
//! node name and align property values of eight bytes or more to eight
//! bytes; versions 16 and 17 store unit names and align to four.
//!
//! The tree is walked through a sliding window, so a FIT that embeds
//! hundreds of megabytes of payload costs only its metadata: property
//! values above [`INLINE_MAX`] are recorded by position and never loaded.

use crate::{Error, Result};

pub(crate) const MAGIC: u32 = 0xd00d_feed;
/// Bytes of the version 17 header.
pub(crate) const HEADER_LEN: usize = 40;
/// Largest property value kept in memory.
const INLINE_MAX: u32 = 64 * 1024;
/// Largest accepted strings block.
const MAX_STRINGS: u32 = 16 << 20;
const MAX_NODES: usize = 1 << 16;
const MAX_PROPS: usize = 1 << 19;
const MAX_DEPTH: usize = 64;
/// Longest accepted node name (a full path before version 16).
const MAX_NAME: usize = 4096;
const WINDOW: usize = 64 * 1024;

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("uboot: device tree: {reason}"))
}

pub(crate) fn be32(buf: &[u8], off: usize) -> u32 {
    let mut word = [0; 4];
    if let Some(src) = buf.get(off..off.saturating_add(4)) {
        word.copy_from_slice(src);
    }
    u32::from_be_bytes(word)
}

/// Random-access byte source: a block device or a caller-supplied slice.
pub(crate) trait Source {
    fn size(&self) -> u64;
    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<()>;
}

pub(crate) struct DevSource<'a>(pub &'a mut dyn crate::block::BlockDevice);

impl Source for DevSource<'_> {
    fn size(&self) -> u64 {
        self.0.total_size()
    }
    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read_at(off, buf)
    }
}

pub(crate) struct SliceSource<'a>(pub &'a [u8]);

impl Source for SliceSource<'_> {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        let src = usize::try_from(off)
            .ok()
            .and_then(|o| self.0.get(o..o.checked_add(buf.len())?))
            .ok_or_else(|| invalid("read past the end"))?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

/// The fixed header of a device tree blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdtHeader {
    /// Size of the whole blob in bytes.
    pub total_size: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub off_mem_rsvmap: u32,
    pub version: u32,
    pub last_comp_version: u32,
    /// Zero before version 2.
    pub boot_cpuid_phys: u32,
    /// Derived from `total_size` before version 3.
    pub size_dt_strings: u32,
    /// Measured while parsing before version 17.
    pub size_dt_struct: u32,
}

impl FdtHeader {
    /// Decode a header, or `None` when `raw` does not start a plausible
    /// device tree.
    pub(crate) fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 28 || be32(raw, 0) != MAGIC {
            return None;
        }
        let version = be32(raw, 20);
        let h = Self {
            total_size: be32(raw, 4),
            off_dt_struct: be32(raw, 8),
            off_dt_strings: be32(raw, 12),
            off_mem_rsvmap: be32(raw, 16),
            version,
            last_comp_version: be32(raw, 24),
            boot_cpuid_phys: if version >= 2 { be32(raw, 28) } else { 0 },
            size_dt_strings: if version >= 3 { be32(raw, 32) } else { 0 },
            size_dt_struct: if version >= 17 { be32(raw, 36) } else { 0 },
        };
        let min = match version {
            0 => return None,
            1 => 28,
            2 => 32,
            3..=16 => 36,
            _ => 40,
        };
        // Readers of version 17 understand anything whose
        // `last_comp_version` is at most 17.
        if h.last_comp_version > 17
            || raw.len() < min
            || h.total_size < min as u32
            || h.off_dt_struct < min as u32
            || h.off_dt_struct >= h.total_size
            || h.off_dt_strings > h.total_size
        {
            return None;
        }
        Some(h)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Prop {
    pub name: String,
    /// Offset of the value from the start of the blob.
    pub off: u32,
    pub len: u32,
    /// The value, when it is at most [`INLINE_MAX`] bytes.
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Node {
    pub name: String,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub props: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventKind {
    Begin,
    End,
    Prop,
    Nop,
    EndTree,
}

/// One structure-block token, kept for region hashing.
#[cfg_attr(not(feature = "uboot-sig"), allow(dead_code))]
#[derive(Debug, Clone, Copy)]
struct Event {
    kind: EventKind,
    /// Offset from the start of the structure block.
    off: u32,
    /// Node index (`Begin`) or property index (`Prop`).
    idx: u32,
}

/// A parsed device tree.
#[derive(Debug, Clone)]
pub(crate) struct Fdt {
    pub header: FdtHeader,
    pub nodes: Vec<Node>,
    pub props: Vec<Prop>,
    events: Vec<Event>,
}

/// Sliding read window over the blob.
struct Window<'a> {
    src: &'a mut dyn Source,
    /// Device offset of the blob.
    base: u64,
    /// Blob-relative end of readable data.
    end: u64,
    buf: Vec<u8>,
    /// Blob-relative offset of `buf[0]`.
    at: u64,
    /// Bytes fetched per refill (at least the request).
    chunk: usize,
}

impl Window<'_> {
    /// `len` bytes at blob offset `off`.
    fn bytes(&mut self, off: u64, len: usize) -> Result<&[u8]> {
        let end = off
            .checked_add(len as u64)
            .filter(|&e| e <= self.end)
            .ok_or_else(|| invalid("structure runs past the blob"))?;
        if off < self.at || end > self.at + self.buf.len() as u64 {
            let n = (self.end - off).min(self.chunk.max(len) as u64) as usize;
            self.buf.resize(n, 0);
            let dev_off = self
                .base
                .checked_add(off)
                .ok_or_else(|| invalid("offset overflow"))?;
            self.src.read(dev_off, &mut self.buf)?;
            self.at = off;
        }
        let start = (off - self.at) as usize;
        self.buf
            .get(start..start + len)
            .ok_or_else(|| invalid("structure runs past the blob"))
    }

    fn u32(&mut self, off: u64) -> Result<u32> {
        Ok(be32(self.bytes(off, 4)?, 0))
    }

    /// NUL-terminated string at `off`, at most [`MAX_NAME`] bytes. Returns
    /// the bytes without the terminator.
    fn cstr(&mut self, off: u64) -> Result<Vec<u8>> {
        let n = (self.end.saturating_sub(off)).min(MAX_NAME as u64 + 1) as usize;
        let raw = self.bytes(off, n)?;
        let len = raw
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| invalid("unterminated node name"))?;
        Ok(raw[..len].to_vec())
    }
}

fn align(v: u64, a: u64) -> u64 {
    v.div_ceil(a).saturating_mul(a)
}

impl Fdt {
    /// Parse the blob that starts at `base` in `src`.
    pub(crate) fn parse(src: &mut dyn Source, base: u64) -> Result<Self> {
        let avail = src.size().saturating_sub(base);
        let mut raw = [0u8; HEADER_LEN];
        let n = avail.min(HEADER_LEN as u64) as usize;
        src.read(base, &mut raw[..n])?;
        let mut header = FdtHeader::parse(&raw[..n]).ok_or_else(|| invalid("bad header"))?;
        let total = u64::from(header.total_size);
        if total > avail {
            return Err(invalid("blob is larger than its device"));
        }
        let strings_off = u64::from(header.off_dt_strings);
        if header.version < 3 {
            header.size_dt_strings = (total - strings_off) as u32;
        }
        let strings_len = header.size_dt_strings;
        if strings_off + u64::from(strings_len) > total {
            return Err(invalid("strings block runs past the blob"));
        }
        if strings_len > MAX_STRINGS {
            return Err(invalid("strings block is too large"));
        }
        let mut strings = vec![0u8; strings_len as usize];
        src.read(base + strings_off, &mut strings)?;

        let struct_off = u64::from(header.off_dt_struct);
        let struct_end = if header.version >= 17 {
            struct_off + u64::from(header.size_dt_struct)
        } else {
            total
        };
        if struct_end > total {
            return Err(invalid("structure block runs past the blob"));
        }
        let old = header.version < 16;
        let mut win = Window {
            src,
            base,
            end: struct_end,
            buf: Vec::new(),
            at: 0,
            chunk: WINDOW * 2,
        };
        let mut fdt = Self {
            header,
            nodes: Vec::new(),
            props: Vec::new(),
            events: Vec::new(),
        };
        let mut stack: Vec<usize> = Vec::new();
        let mut pos = struct_off;
        let mut done_root = false;
        loop {
            let tag_off = (pos - struct_off) as u32;
            let tag = win.u32(pos)?;
            pos += 4;
            match tag {
                FDT_BEGIN_NODE => {
                    if done_root {
                        return Err(invalid("more than one root node"));
                    }
                    if stack.len() >= MAX_DEPTH || fdt.nodes.len() >= MAX_NODES {
                        return Err(invalid("tree is too deep or too large"));
                    }
                    let raw = win.cstr(pos)?;
                    pos = align(pos + raw.len() as u64 + 1, 4);
                    let mut name = String::from_utf8_lossy(&raw).into_owned();
                    if old {
                        // Versions 1-3 store the full path.
                        if let Some(i) = name.rfind('/') {
                            name.drain(..=i);
                        }
                    }
                    if stack.is_empty() {
                        name.clear();
                    }
                    let idx = fdt.nodes.len();
                    let parent = stack.last().copied();
                    if let Some(p) = parent.and_then(|p| fdt.nodes.get_mut(p)) {
                        p.children.push(idx);
                    }
                    fdt.nodes.push(Node {
                        name,
                        parent,
                        ..Node::default()
                    });
                    fdt.events.push(Event {
                        kind: EventKind::Begin,
                        off: tag_off,
                        idx: idx as u32,
                    });
                    stack.push(idx);
                }
                FDT_END_NODE => {
                    if stack.pop().is_none() {
                        return Err(invalid("unbalanced END_NODE"));
                    }
                    done_root = stack.is_empty();
                    fdt.events.push(Event {
                        kind: EventKind::End,
                        off: tag_off,
                        idx: 0,
                    });
                }
                FDT_PROP => {
                    let Some(&node) = stack.last() else {
                        return Err(invalid("property outside a node"));
                    };
                    if fdt.props.len() >= MAX_PROPS {
                        return Err(invalid("too many properties"));
                    }
                    let len = win.u32(pos)?;
                    let name_off = win.u32(pos + 4)? as usize;
                    pos += 8;
                    if old && len >= 8 {
                        pos = align(pos, 8);
                    }
                    let value_end = pos + u64::from(len);
                    if value_end > struct_end {
                        return Err(invalid("property value runs past the structure block"));
                    }
                    let name = strings
                        .get(name_off..)
                        .and_then(|s| s.iter().position(|&b| b == 0).map(|n| &s[..n]))
                        .ok_or_else(|| invalid("property name outside the strings block"))?;
                    let data = if len <= INLINE_MAX {
                        Some(win.bytes(pos, len as usize)?.to_vec())
                    } else {
                        None
                    };
                    let idx = fdt.props.len();
                    fdt.props.push(Prop {
                        name: String::from_utf8_lossy(name).into_owned(),
                        off: pos as u32,
                        len,
                        data,
                    });
                    if let Some(n) = fdt.nodes.get_mut(node) {
                        n.props.push(idx);
                    }
                    fdt.events.push(Event {
                        kind: EventKind::Prop,
                        off: tag_off,
                        idx: idx as u32,
                    });
                    pos = align(value_end, 4);
                }
                FDT_NOP => {
                    if fdt.events.len() >= MAX_PROPS {
                        return Err(invalid("too many tokens"));
                    }
                    fdt.events.push(Event {
                        kind: EventKind::Nop,
                        off: tag_off,
                        idx: 0,
                    });
                }
                FDT_END => {
                    if !stack.is_empty() || !done_root {
                        return Err(invalid("END inside a node"));
                    }
                    fdt.events.push(Event {
                        kind: EventKind::EndTree,
                        off: tag_off,
                        idx: 0,
                    });
                    break;
                }
                _ => return Err(invalid("unknown structure token")),
            }
        }
        if fdt.header.version < 17 {
            fdt.header.size_dt_struct = (pos - struct_off) as u32;
        }
        Ok(fdt)
    }

    pub(crate) fn child(&self, node: usize, name: &str) -> Option<usize> {
        self.nodes
            .get(node)?
            .children
            .iter()
            .copied()
            .find(|&c| self.nodes.get(c).is_some_and(|n| n.name == name))
    }

    pub(crate) fn children(&self, node: usize) -> &[usize] {
        self.nodes.get(node).map_or(&[], |n| &n.children)
    }

    pub(crate) fn name(&self, node: usize) -> &str {
        self.nodes.get(node).map_or("", |n| &n.name)
    }

    pub(crate) fn prop(&self, node: usize, name: &str) -> Option<&Prop> {
        self.nodes
            .get(node)?
            .props
            .iter()
            .filter_map(|&p| self.props.get(p))
            .find(|p| p.name == name)
    }

    pub(crate) fn bytes(&self, node: usize, name: &str) -> Option<&[u8]> {
        self.prop(node, name)?.data.as_deref()
    }

    /// First string of a string property.
    pub(crate) fn string(&self, node: usize, name: &str) -> Option<String> {
        self.strings(node, name).into_iter().next()
    }

    /// Every string of a string-list property.
    pub(crate) fn strings(&self, node: usize, name: &str) -> Vec<String> {
        let Some(raw) = self.bytes(node, name) else {
            return Vec::new();
        };
        let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
        if raw.is_empty() {
            return Vec::new();
        }
        raw.split(|&b| b == 0)
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect()
    }

    /// A one- or two-cell big-endian integer.
    pub(crate) fn uint(&self, node: usize, name: &str) -> Option<u64> {
        match self.bytes(node, name)? {
            b if b.len() == 4 => Some(u64::from(be32(b, 0))),
            b if b.len() == 8 => Some(u64::from(be32(b, 0)) << 32 | u64::from(be32(b, 4))),
            _ => None,
        }
    }

    /// Absolute path of `node`; the root is `/`.
    pub(crate) fn path(&self, node: usize) -> String {
        let mut parts = Vec::new();
        let mut cur = Some(node);
        // The parent chain is acyclic by construction; the depth cap bounds it.
        while let Some(n) = cur.and_then(|c| self.nodes.get(c)) {
            if n.parent.is_some() {
                parts.push(n.name.as_str());
            }
            cur = n.parent;
        }
        if parts.is_empty() {
            return "/".into();
        }
        let mut out = String::new();
        for p in parts.iter().rev() {
            out.push('/');
            out.push_str(p);
        }
        out
    }

    /// The byte ranges of the structure block (offsets from its start) that
    /// a FIT configuration signature covers: U-Boot's `fdt_find_regions`.
    ///
    /// A node named in `include` contributes its own tokens and properties
    /// and the BEGIN/END tokens of its direct children; properties named in
    /// `exclude` are always left out. The final END token is always covered.
    #[cfg_attr(not(feature = "uboot-sig"), allow(dead_code))]
    pub(crate) fn regions(&self, include: &[String], exclude: &[&str]) -> Vec<(u32, u32)> {
        let mut regions: Vec<(u32, u32)> = Vec::new();
        let mut start: Option<u32> = None;
        let mut want = 0u8;
        let mut stack: Vec<u8> = Vec::new();
        let struct_size = self.header.size_dt_struct;
        for (i, ev) in self.events.iter().enumerate() {
            let next = self.events.get(i + 1).map_or(struct_size, |e| e.off);
            let mut stop_at = next;
            let included = match ev.kind {
                EventKind::Prop => {
                    stop_at = ev.off;
                    want >= 2
                        && self
                            .props
                            .get(ev.idx as usize)
                            .is_some_and(|p| !exclude.contains(&p.name.as_str()))
                }
                EventKind::Nop => {
                    stop_at = ev.off;
                    want >= 2
                }
                EventKind::Begin => {
                    stack.push(want);
                    if want == 1 {
                        stop_at = ev.off;
                    }
                    let path = self.path(ev.idx as usize);
                    if include.contains(&path) {
                        want = 2;
                    } else if want > 0 {
                        want -= 1;
                    } else {
                        stop_at = ev.off;
                    }
                    want > 0
                }
                EventKind::End => {
                    let inc = want > 0;
                    want = stack.pop().unwrap_or(0);
                    inc
                }
                EventKind::EndTree => true,
            };
            if included && start.is_none() {
                // Merge with the previous region when they touch.
                start = match regions.last() {
                    Some(&(o, l)) if o + l == ev.off => {
                        regions.pop();
                        Some(o)
                    }
                    _ => Some(ev.off),
                };
            }
            if !included && let Some(s) = start.take() {
                regions.push((s, stop_at.saturating_sub(s)));
            }
        }
        if let Some(s) = start {
            regions.push((s, struct_size.saturating_sub(s)));
        }
        regions
    }
}

/// Names of the nodes directly below the root, read without loading any
/// property value. Stops after `limit` tokens; a malformed tree yields the
/// names found so far.
pub(crate) fn top_level_nodes(src: &mut dyn Source, base: u64, limit: usize) -> Vec<String> {
    let mut names = Vec::new();
    let avail = src.size().saturating_sub(base);
    let mut raw = [0u8; HEADER_LEN];
    let n = avail.min(HEADER_LEN as u64) as usize;
    if src.read(base, &mut raw[..n]).is_err() {
        return names;
    }
    let Some(header) = FdtHeader::parse(&raw[..n]) else {
        return names;
    };
    let old = header.version < 16;
    let mut win = Window {
        src,
        base,
        end: u64::from(header.total_size).min(avail),
        buf: Vec::new(),
        at: 0,
        chunk: 4096,
    };
    let mut pos = u64::from(header.off_dt_struct);
    let mut depth = 0usize;
    for _ in 0..limit {
        let Ok(tag) = win.u32(pos) else { break };
        pos += 4;
        match tag {
            FDT_BEGIN_NODE => {
                let Ok(name) = win.cstr(pos) else { break };
                pos = align(pos + name.len() as u64 + 1, 4);
                if depth == 1 {
                    let name = String::from_utf8_lossy(&name).into_owned();
                    names.push(match name.rfind('/') {
                        Some(i) if old => name[i + 1..].to_string(),
                        _ => name,
                    });
                }
                depth += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            FDT_PROP => {
                let Ok(len) = win.u32(pos) else { break };
                pos += 8;
                if old && len >= 8 {
                    pos = align(pos, 8);
                }
                pos = align(pos + u64::from(len), 4);
            }
            FDT_NOP => {}
            _ => break,
        }
    }
    names
}
