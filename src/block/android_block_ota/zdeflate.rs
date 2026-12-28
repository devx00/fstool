//! A bit-exact reimplementation of zlib's `deflate` for raw streams.
//!
//! imgdiff patches store the *uncompressed* form of a DEFLATE member plus
//! the zlib parameters that reproduce the original compressed bytes; the
//! updater recompresses with zlib and expects identical output. Any other
//! encoder is useless here, so this follows zlib 1.2.12+/1.3 decision for
//! decision: the hash chains over a 32 KiB sliding window, `deflate_fast`
//! (levels 1-3), `deflate_slow` (levels 4-9), `deflate_huff`, `deflate_rle`,
//! and the block writer of `trees.c` (Huffman construction with zlib's heap
//! tie-breaking, length limiting, stored/fixed/dynamic choice).
//!
//! Level 0 (stored only) is not implemented; imgdiff never records it.

// The table builders walk several parallel arrays by index, as zlib does.
#![allow(clippy::needless_range_loop)]

use crate::{Error, Result};

const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const WSIZE: usize = 1 << 15;
const WMASK: usize = WSIZE - 1;
const WINDOW: usize = 2 * WSIZE;
const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;
const MAX_DIST: usize = WSIZE - MIN_LOOKAHEAD;
const TOO_FAR: usize = 4096;

const L_CODES: usize = 286;
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP_SIZE: usize = 2 * L_CODES + 1;
const LITERALS: usize = 256;
const END_BLOCK: usize = 256;
const MAX_BITS: usize = 15;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;

const EXTRA_LBITS: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const EXTRA_DBITS: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const EXTRA_BLBITS: [u8; 19] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [u8; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const STRATEGY_FILTERED: i32 = 1;
const STRATEGY_HUFFMAN_ONLY: i32 = 2;
const STRATEGY_RLE: i32 = 3;
const STRATEGY_FIXED: i32 = 4;

/// `(good_length, max_lazy, nice_length, max_chain)` per level 1-9.
const CONFIG: [(usize, usize, usize, usize); 9] = [
    (4, 4, 8, 4),
    (4, 5, 16, 8),
    (4, 6, 32, 32),
    (4, 4, 16, 16),
    (8, 16, 32, 32),
    (8, 16, 128, 128),
    (8, 32, 128, 256),
    (32, 128, 258, 1024),
    (32, 258, 258, 4096),
];

/// One Huffman tree under construction (zlib's `ct_data` arrays).
struct Tree {
    freq: Vec<u16>,
    code: Vec<u16>,
    dad: Vec<u16>,
    len: Vec<u16>,
    max_code: usize,
}

impl Tree {
    fn new(size: usize) -> Self {
        Self {
            freq: vec![0; size],
            code: vec![0; size],
            dad: vec![0; size],
            len: vec![0; size],
            max_code: 0,
        }
    }
}

/// Static description of a tree kind (zlib's `static_tree_desc`).
struct Kind {
    static_len: Option<&'static [u8]>,
    extra: &'static [u8],
    base: usize,
    elems: usize,
    max_length: usize,
}

struct Tables {
    static_lcode: [u16; L_CODES + 2],
    length_code: [u8; 256],
    base_length: [u16; 29],
    dist_code: [u8; 512],
    base_dist: [u16; 30],
}

fn bi_reverse(code: u16, len: usize) -> u16 {
    if len == 0 {
        0
    } else {
        code.reverse_bits() >> (16 - len)
    }
}

impl Tables {
    fn new() -> Self {
        let mut t = Tables {
            static_lcode: [0; L_CODES + 2],
            length_code: [0; 256],
            base_length: [0; 29],
            dist_code: [0; 512],
            base_dist: [0; 30],
        };
        let mut length = 0usize;
        for code in 0..28 {
            t.base_length[code] = length as u16;
            for _ in 0..1usize << EXTRA_LBITS[code] {
                t.length_code[length] = code as u8;
                length += 1;
            }
        }
        // Length 258 gets its own code (285) instead of 284 + 5 extra bits.
        t.length_code[length - 1] = 28;
        t.base_length[28] = 0;
        let mut dist = 0usize;
        for code in 0..16 {
            t.base_dist[code] = dist as u16;
            for _ in 0..1usize << EXTRA_DBITS[code] {
                t.dist_code[dist] = code as u8;
                dist += 1;
            }
        }
        dist >>= 7;
        for code in 16..D_CODES {
            t.base_dist[code] = (dist << 7) as u16;
            for _ in 0..1usize << (EXTRA_DBITS[code] - 7) {
                t.dist_code[256 + dist] = code as u8;
                dist += 1;
            }
        }
        let mut bl_count = [0u16; MAX_BITS + 1];
        for &l in &STATIC_LLEN {
            bl_count[l as usize] += 1;
        }
        let mut next = [0u16; MAX_BITS + 1];
        let mut code = 0u16;
        for bits in 1..=MAX_BITS {
            code = (code + bl_count[bits - 1]) << 1;
            next[bits] = code;
        }
        for n in 0..L_CODES + 2 {
            let len = STATIC_LLEN[n] as usize;
            t.static_lcode[n] = bi_reverse(next[len], len);
            next[len] += 1;
        }
        t
    }

    fn d_code(&self, dist: usize) -> usize {
        if dist < 256 {
            self.dist_code[dist] as usize
        } else {
            self.dist_code[256 + (dist >> 7)] as usize
        }
    }
}

static STATIC_DLEN: [u8; D_CODES] = [5; D_CODES];

const fn static_llen() -> [u8; L_CODES + 2] {
    let mut l = [8u8; L_CODES + 2];
    let mut i = 144;
    while i < 256 {
        l[i] = 9;
        i += 1;
    }
    while i < 280 {
        l[i] = 7;
        i += 1;
    }
    l
}

static STATIC_LLEN: [u8; L_CODES + 2] = static_llen();

struct Deflater<'a> {
    data: &'a [u8],
    /// Offset in `data` of window position 0.
    base: usize,
    strstart: usize,
    /// Valid bytes in the window.
    filled: usize,
    /// Window-relative start of the current block; negative once the block
    /// start has slid out of the window.
    block_start: i64,
    head: Vec<u16>,
    prev: Vec<u16>,
    hash_mask: usize,
    hash_shift: usize,
    match_start: i64,
    prev_length: usize,
    good_match: usize,
    max_lazy: usize,
    nice_match: usize,
    max_chain: usize,
    strategy: i32,
    tables: Tables,
    ltree: Tree,
    dtree: Tree,
    bltree: Tree,
    heap: [usize; HEAP_SIZE],
    heap_len: usize,
    heap_max: usize,
    depth: [u8; HEAP_SIZE],
    bl_count: [u16; MAX_BITS + 1],
    opt_len: u64,
    static_len: u64,
    /// `(distance, length - 3 or literal)`.
    syms: Vec<(u16, u8)>,
    sym_limit: usize,
    out: Vec<u8>,
    bit_buf: u64,
    bit_count: u32,
}

impl Deflater<'_> {
    fn w(&self, i: usize) -> u8 {
        if i < self.filled {
            self.data.get(self.base + i).copied().unwrap_or(0)
        } else {
            0
        }
    }

    fn lookahead(&self) -> usize {
        self.filled - self.strstart
    }

    fn avail_in(&self) -> usize {
        self.data.len() - (self.base + self.filled)
    }

    fn fill_window(&mut self) {
        loop {
            let mut more = WINDOW - self.filled;
            if self.strstart >= WSIZE + MAX_DIST {
                self.base += WSIZE;
                self.strstart -= WSIZE;
                self.filled -= WSIZE;
                self.match_start -= WSIZE as i64;
                self.block_start -= WSIZE as i64;
                for h in self.head.iter_mut().chain(self.prev.iter_mut()) {
                    *h = (*h as usize).saturating_sub(WSIZE) as u16;
                }
                more += WSIZE;
            }
            let avail = self.avail_in();
            if avail == 0 {
                break;
            }
            self.filled += avail.min(more);
            if self.lookahead() >= MIN_LOOKAHEAD || self.avail_in() == 0 {
                break;
            }
        }
    }

    fn hash(&self, at: usize) -> usize {
        ((usize::from(self.w(at)) << (2 * self.hash_shift))
            ^ (usize::from(self.w(at + 1)) << self.hash_shift)
            ^ usize::from(self.w(at + 2)))
            & self.hash_mask
    }

    /// zlib's `INSERT_STRING`: returns the previous head of the chain.
    fn insert(&mut self, at: usize) -> usize {
        let h = self.hash(at);
        let head = self.head[h];
        self.prev[at & WMASK] = head;
        self.head[h] = at as u16;
        usize::from(head)
    }

    fn longest_match(&mut self, mut cur_match: usize) -> usize {
        let mut chain = self.max_chain;
        let scan = self.strstart;
        let mut best_len = self.prev_length;
        let lookahead = self.lookahead();
        let nice = self.nice_match.min(lookahead);
        let limit = scan.saturating_sub(MAX_DIST);
        if self.prev_length >= self.good_match {
            chain >>= 2;
        }
        let mut scan_end1 = self.w(scan + best_len - 1);
        let mut scan_end = self.w(scan + best_len);
        loop {
            if self.w(cur_match + best_len) == scan_end
                && self.w(cur_match + best_len - 1) == scan_end1
                && self.w(cur_match) == self.w(scan)
                && self.w(cur_match + 1) == self.w(scan + 1)
            {
                // Byte 2 is equal whenever the first two are: both strings
                // hash to the same chain.
                let mut len = 3;
                while len < MAX_MATCH && self.w(scan + len) == self.w(cur_match + len) {
                    len += 1;
                }
                if len > best_len {
                    self.match_start = cur_match as i64;
                    best_len = len;
                    if len >= nice {
                        break;
                    }
                    scan_end1 = self.w(scan + best_len - 1);
                    scan_end = self.w(scan + best_len);
                }
            }
            cur_match = usize::from(self.prev[cur_match & WMASK]);
            chain -= 1;
            if cur_match <= limit || chain == 0 {
                break;
            }
        }
        best_len.min(lookahead)
    }

    // ---- trees.c ---------------------------------------------------------

    fn send_bits(&mut self, value: u32, length: u32) {
        self.bit_buf |= u64::from(value) << self.bit_count;
        self.bit_count += length;
        while self.bit_count >= 8 {
            self.out.push(self.bit_buf as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    fn windup(&mut self) {
        if self.bit_count > 0 {
            self.out.push(self.bit_buf as u8);
        }
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn init_block(&mut self) {
        self.ltree.freq.fill(0);
        self.dtree.freq.fill(0);
        self.bltree.freq.fill(0);
        self.ltree.freq[END_BLOCK] = 1;
        self.opt_len = 0;
        self.static_len = 0;
        self.syms.clear();
    }

    /// Record a literal (`dist == 0`) or a match; true when the block is full.
    fn tally(&mut self, dist: usize, lc: usize) -> bool {
        self.syms.push((dist as u16, lc as u8));
        if dist == 0 {
            self.ltree.freq[lc] += 1;
        } else {
            let code = self.tables.length_code[lc] as usize + LITERALS + 1;
            self.ltree.freq[code] += 1;
            let d = self.tables.d_code(dist - 1);
            self.dtree.freq[d] += 1;
        }
        self.syms.len() == self.sym_limit
    }

    fn smaller(tree: &Tree, depth: &[u8; HEAP_SIZE], n: usize, m: usize) -> bool {
        tree.freq[n] < tree.freq[m] || (tree.freq[n] == tree.freq[m] && depth[n] <= depth[m])
    }

    fn pqdownheap(&mut self, tree: &Tree, mut k: usize) {
        let v = self.heap[k];
        let mut j = k << 1;
        while j <= self.heap_len {
            if j < self.heap_len && Self::smaller(tree, &self.depth, self.heap[j + 1], self.heap[j])
            {
                j += 1;
            }
            if Self::smaller(tree, &self.depth, v, self.heap[j]) {
                break;
            }
            self.heap[k] = self.heap[j];
            k = j;
            j <<= 1;
        }
        self.heap[k] = v;
    }

    fn gen_bitlen(&mut self, tree: &mut Tree, kind: &Kind) {
        let max_length = kind.max_length;
        let mut overflow = 0i32;
        self.bl_count = [0; MAX_BITS + 1];
        tree.len[self.heap[self.heap_max]] = 0;
        let mut h = self.heap_max + 1;
        while h < HEAP_SIZE {
            let n = self.heap[h];
            let mut bits = tree.len[tree.dad[n] as usize] as usize + 1;
            if bits > max_length {
                bits = max_length;
                overflow += 1;
            }
            tree.len[n] = bits as u16;
            h += 1;
            if n > tree.max_code {
                continue;
            }
            self.bl_count[bits] += 1;
            let xbits = if n >= kind.base {
                usize::from(kind.extra[n - kind.base])
            } else {
                0
            };
            let f = u64::from(tree.freq[n]);
            self.opt_len = self.opt_len.wrapping_add(f * (bits + xbits) as u64);
            if let Some(sl) = kind.static_len {
                self.static_len = self
                    .static_len
                    .wrapping_add(f * (usize::from(sl[n]) + xbits) as u64);
            }
        }
        if overflow == 0 {
            return;
        }
        loop {
            let mut bits = max_length - 1;
            while self.bl_count[bits] == 0 {
                bits -= 1;
            }
            self.bl_count[bits] -= 1;
            self.bl_count[bits + 1] += 2;
            self.bl_count[max_length] -= 1;
            overflow -= 2;
            if overflow <= 0 {
                break;
            }
        }
        for bits in (1..=max_length).rev() {
            let mut n = self.bl_count[bits];
            while n != 0 {
                h -= 1;
                let m = self.heap[h];
                if m > tree.max_code {
                    continue;
                }
                if tree.len[m] as usize != bits {
                    // opt_len is unsigned in zlib too; the sum never goes
                    // negative because lengths only grow for rare symbols.
                    self.opt_len = self.opt_len.wrapping_add(
                        (bits as u64)
                            .wrapping_sub(u64::from(tree.len[m]))
                            .wrapping_mul(u64::from(tree.freq[m])),
                    );
                    tree.len[m] = bits as u16;
                }
                n -= 1;
            }
        }
    }

    fn gen_codes(&self, tree: &mut Tree) {
        let mut next = [0u16; MAX_BITS + 1];
        let mut code = 0u16;
        for bits in 1..=MAX_BITS {
            code = code.wrapping_add(self.bl_count[bits - 1]) << 1;
            next[bits] = code;
        }
        for n in 0..=tree.max_code {
            let len = tree.len[n] as usize;
            if len != 0 {
                tree.code[n] = bi_reverse(next[len], len);
                next[len] = next[len].wrapping_add(1);
            }
        }
    }

    fn build_tree(&mut self, tree: &mut Tree, kind: &Kind) {
        let elems = kind.elems;
        let mut max_code: i32 = -1;
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE;
        for n in 0..elems {
            if tree.freq[n] != 0 {
                self.heap_len += 1;
                self.heap[self.heap_len] = n;
                max_code = n as i32;
                self.depth[n] = 0;
            } else {
                tree.len[n] = 0;
            }
        }
        // The format needs at least two codes, even unused ones.
        while self.heap_len < 2 {
            let node = if max_code < 2 {
                max_code += 1;
                max_code as usize
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len] = node;
            tree.freq[node] = 1;
            self.depth[node] = 0;
            self.opt_len = self.opt_len.wrapping_sub(1);
            if let Some(sl) = kind.static_len {
                self.static_len = self.static_len.wrapping_sub(u64::from(sl[node]));
            }
        }
        tree.max_code = max_code as usize;
        for n in (1..=self.heap_len / 2).rev() {
            self.pqdownheap(tree, n);
        }
        let mut node = elems;
        loop {
            let n = self.heap[1];
            self.heap[1] = self.heap[self.heap_len];
            self.heap_len -= 1;
            self.pqdownheap(tree, 1);
            let m = self.heap[1];
            self.heap_max -= 1;
            self.heap[self.heap_max] = n;
            self.heap_max -= 1;
            self.heap[self.heap_max] = m;
            tree.freq[node] = tree.freq[n].wrapping_add(tree.freq[m]);
            self.depth[node] = self.depth[n].max(self.depth[m]).wrapping_add(1);
            tree.dad[n] = node as u16;
            tree.dad[m] = node as u16;
            self.heap[1] = node;
            node += 1;
            self.pqdownheap(tree, 1);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max] = self.heap[1];
        self.gen_bitlen(tree, kind);
        self.gen_codes(tree);
    }

    /// Walk the run-length coding of a code-length table; `emit` receives
    /// `(symbol, repeat, extra_value, extra_bits)`.
    fn code_length_runs(tree: &Tree, mut emit: impl FnMut(usize, usize, u32, u32)) {
        let max_code = tree.max_code;
        let len_at = |n: usize| {
            if n > max_code { 0xffff } else { tree.len[n] }
        };
        let mut prevlen = -1i32;
        let mut nextlen = tree.len[0];
        let mut count = 0usize;
        let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = len_at(n + 1);
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                emit(curlen as usize, count, 0, 0);
            } else if curlen != 0 {
                if i32::from(curlen) != prevlen {
                    emit(curlen as usize, 1, 0, 0);
                    count -= 1;
                }
                emit(REP_3_6, 1, count as u32 - 3, 2);
            } else if count <= 10 {
                emit(REPZ_3_10, 1, count as u32 - 3, 3);
            } else {
                emit(REPZ_11_138, 1, count as u32 - 11, 7);
            }
            count = 0;
            prevlen = i32::from(curlen);
            (max_count, min_count) = if nextlen == 0 {
                (138, 3)
            } else if curlen == nextlen {
                (6, 3)
            } else {
                (7, 4)
            };
        }
    }

    fn send_tree(&mut self, which_dist: bool) {
        let mut runs = Vec::new();
        Self::code_length_runs(
            if which_dist { &self.dtree } else { &self.ltree },
            |sym, repeat, extra, bits| runs.push((sym, repeat, extra, bits)),
        );
        for (sym, repeat, extra, bits) in runs {
            for _ in 0..repeat {
                let (code, len) = (self.bltree.code[sym], self.bltree.len[sym]);
                self.send_bits(u32::from(code), u32::from(len));
            }
            if bits != 0 {
                self.send_bits(extra, bits);
            }
        }
    }

    fn compress_block(&mut self, fixed: bool) {
        let syms = std::mem::take(&mut self.syms);
        for &(dist, lc) in &syms {
            let (dist, lc) = (usize::from(dist), usize::from(lc));
            if dist == 0 {
                self.send_lit(lc, fixed);
            } else {
                let code = self.tables.length_code[lc] as usize;
                self.send_lit(code + LITERALS + 1, fixed);
                let extra = u32::from(EXTRA_LBITS[code]);
                if extra != 0 {
                    self.send_bits((lc - self.tables.base_length[code] as usize) as u32, extra);
                }
                let d = dist - 1;
                let code = self.tables.d_code(d);
                if fixed {
                    self.send_bits(u32::from(bi_reverse(code as u16, 5)), 5);
                } else {
                    let (c, l) = (self.dtree.code[code], self.dtree.len[code]);
                    self.send_bits(u32::from(c), u32::from(l));
                }
                let extra = u32::from(EXTRA_DBITS[code]);
                if extra != 0 {
                    self.send_bits((d - self.tables.base_dist[code] as usize) as u32, extra);
                }
            }
        }
        self.send_lit(END_BLOCK, fixed);
        self.syms = syms;
    }

    fn send_lit(&mut self, sym: usize, fixed: bool) {
        let (code, len) = if fixed {
            (self.tables.static_lcode[sym], u16::from(STATIC_LLEN[sym]))
        } else {
            (self.ltree.code[sym], self.ltree.len[sym])
        };
        self.send_bits(u32::from(code), u32::from(len));
    }

    /// zlib's `FLUSH_BLOCK` / `_tr_flush_block`.
    fn flush_block(&mut self, last: bool) -> Result<()> {
        let stored_len = (self.strstart as i64 - self.block_start) as u64;
        let lkind = Kind {
            static_len: Some(&STATIC_LLEN),
            extra: &EXTRA_LBITS,
            base: LITERALS + 1,
            elems: L_CODES,
            max_length: MAX_BITS,
        };
        let dkind = Kind {
            static_len: Some(&STATIC_DLEN),
            extra: &EXTRA_DBITS,
            base: 0,
            elems: D_CODES,
            max_length: MAX_BITS,
        };
        let blkind = Kind {
            static_len: None,
            extra: &EXTRA_BLBITS,
            base: 0,
            elems: BL_CODES,
            max_length: 7,
        };
        let mut ltree = std::mem::replace(&mut self.ltree, Tree::new(0));
        self.build_tree(&mut ltree, &lkind);
        self.ltree = ltree;
        let mut dtree = std::mem::replace(&mut self.dtree, Tree::new(0));
        self.build_tree(&mut dtree, &dkind);
        self.dtree = dtree;
        // build_bl_tree
        let mut bl_freq = [0u16; BL_CODES];
        for tree in [&self.ltree, &self.dtree] {
            Self::code_length_runs(tree, |sym, repeat, _, _| bl_freq[sym] += repeat as u16);
        }
        let mut bltree = std::mem::replace(&mut self.bltree, Tree::new(0));
        bltree.freq[..BL_CODES].copy_from_slice(&bl_freq);
        self.build_tree(&mut bltree, &blkind);
        self.bltree = bltree;
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 && self.bltree.len[BL_ORDER[max_blindex] as usize] == 0 {
            max_blindex -= 1;
        }
        self.opt_len = self
            .opt_len
            .wrapping_add(3 * (max_blindex as u64 + 1) + 5 + 5 + 4);

        let mut opt_lenb = (self.opt_len.wrapping_add(3 + 7)) >> 3;
        let static_lenb = (self.static_len.wrapping_add(3 + 7)) >> 3;
        if static_lenb <= opt_lenb || self.strategy == STRATEGY_FIXED {
            opt_lenb = static_lenb;
        }
        if stored_len + 4 <= opt_lenb && self.block_start >= 0 {
            if stored_len > 0xffff {
                return Err(Error::Unsupported(
                    "imgdiff: stored block longer than 65535 bytes".into(),
                ));
            }
            self.send_bits(u32::from(last), 3);
            self.windup();
            let len = stored_len as u16;
            self.out.extend_from_slice(&len.to_le_bytes());
            self.out.extend_from_slice(&(!len).to_le_bytes());
            let start = self.base + self.block_start as usize;
            self.out
                .extend_from_slice(&self.data[start..start + stored_len as usize]);
        } else if static_lenb == opt_lenb {
            self.send_bits(2 + u32::from(last), 3);
            self.compress_block(true);
        } else {
            self.send_bits(4 + u32::from(last), 3);
            let (lcodes, dcodes, blcodes) = (
                self.ltree.max_code + 1,
                self.dtree.max_code + 1,
                max_blindex + 1,
            );
            self.send_bits(lcodes as u32 - 257, 5);
            self.send_bits(dcodes as u32 - 1, 5);
            self.send_bits(blcodes as u32 - 4, 4);
            for &rank in BL_ORDER.iter().take(blcodes) {
                let len = self.bltree.len[rank as usize];
                self.send_bits(u32::from(len), 3);
            }
            self.send_tree(false);
            self.send_tree(true);
            self.compress_block(false);
        }
        self.init_block();
        if last {
            self.windup();
        }
        self.block_start = self.strstart as i64;
        Ok(())
    }

    // ---- deflate.c -------------------------------------------------------

    fn deflate_fast(&mut self) -> Result<()> {
        loop {
            if self.lookahead() < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead() == 0 {
                    break;
                }
            }
            let mut hash_head = 0;
            if self.lookahead() >= MIN_MATCH {
                hash_head = self.insert(self.strstart);
            }
            let mut match_length = 0;
            if hash_head != 0 && self.strstart - hash_head <= MAX_DIST {
                match_length = self.longest_match(hash_head);
            }
            let flush;
            if match_length >= MIN_MATCH {
                let dist = (self.strstart as i64 - self.match_start) as usize;
                flush = self.tally(dist, match_length - MIN_MATCH);
                let lookahead = self.lookahead() - match_length;
                if match_length <= self.max_lazy && lookahead >= MIN_MATCH {
                    for _ in 1..match_length {
                        self.strstart += 1;
                        self.insert(self.strstart);
                    }
                    self.strstart += 1;
                } else {
                    self.strstart += match_length;
                }
            } else {
                let lit = self.w(self.strstart);
                flush = self.tally(0, usize::from(lit));
                self.strstart += 1;
            }
            if flush {
                self.flush_block(false)?;
            }
        }
        self.flush_block(true)
    }

    fn deflate_slow(&mut self) -> Result<()> {
        let mut match_length = MIN_MATCH - 1;
        let mut match_available = false;
        loop {
            if self.lookahead() < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead() == 0 {
                    break;
                }
            }
            let mut hash_head = 0;
            if self.lookahead() >= MIN_MATCH {
                hash_head = self.insert(self.strstart);
            }
            self.prev_length = match_length;
            let prev_match = self.match_start;
            match_length = MIN_MATCH - 1;
            if hash_head != 0
                && self.prev_length < self.max_lazy
                && self.strstart - hash_head <= MAX_DIST
            {
                match_length = self.longest_match(hash_head);
                if match_length <= 5
                    && (self.strategy == STRATEGY_FILTERED
                        || (match_length == MIN_MATCH
                            && self.strstart as i64 - self.match_start > TOO_FAR as i64))
                {
                    match_length = MIN_MATCH - 1;
                }
            }
            if self.prev_length >= MIN_MATCH && match_length <= self.prev_length {
                let max_insert = self.strstart + self.lookahead() - MIN_MATCH;
                let dist = (self.strstart as i64 - 1 - prev_match) as usize;
                let flush = self.tally(dist, self.prev_length - MIN_MATCH);
                // The previous match covers strstart - 1 .. + prev_length.
                for _ in 0..self.prev_length - 2 {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        self.insert(self.strstart);
                    }
                }
                match_available = false;
                match_length = MIN_MATCH - 1;
                self.strstart += 1;
                if flush {
                    self.flush_block(false)?;
                }
            } else if match_available {
                let lit = self.w(self.strstart - 1);
                if self.tally(0, usize::from(lit)) {
                    self.flush_block(false)?;
                }
                self.strstart += 1;
            } else {
                match_available = true;
                self.strstart += 1;
            }
        }
        if match_available {
            let lit = self.w(self.strstart - 1);
            self.tally(0, usize::from(lit));
        }
        self.flush_block(true)
    }

    fn deflate_huff(&mut self) -> Result<()> {
        loop {
            if self.lookahead() == 0 {
                self.fill_window();
                if self.lookahead() == 0 {
                    break;
                }
            }
            let lit = self.w(self.strstart);
            let flush = self.tally(0, usize::from(lit));
            self.strstart += 1;
            if flush {
                self.flush_block(false)?;
            }
        }
        self.flush_block(true)
    }

    fn deflate_rle(&mut self) -> Result<()> {
        loop {
            if self.lookahead() <= MAX_MATCH {
                self.fill_window();
                if self.lookahead() == 0 {
                    break;
                }
            }
            let mut match_length = 0;
            if self.lookahead() >= MIN_MATCH && self.strstart > 0 {
                let prev = self.w(self.strstart - 1);
                let s = self.strstart;
                if prev == self.w(s) && prev == self.w(s + 1) && prev == self.w(s + 2) {
                    let mut len = 3;
                    while len < MAX_MATCH && self.w(s + len) == prev {
                        len += 1;
                    }
                    match_length = len.min(self.lookahead());
                }
            }
            let flush;
            if match_length >= MIN_MATCH {
                flush = self.tally(1, match_length - MIN_MATCH);
                self.strstart += match_length;
            } else {
                let lit = self.w(self.strstart);
                flush = self.tally(0, usize::from(lit));
                self.strstart += 1;
            }
            if flush {
                self.flush_block(false)?;
            }
        }
        self.flush_block(true)
    }
}

/// Compress `data` exactly as zlib's
/// `deflateInit2(level, Z_DEFLATED, -15, mem_level, strategy)` followed by
/// `deflate(Z_FINISH)` would.
pub(crate) fn deflate(data: &[u8], level: i32, mem_level: i32, strategy: i32) -> Result<Vec<u8>> {
    if !(1..=9).contains(&level) || !(1..=9).contains(&mem_level) || !(0..=4).contains(&strategy) {
        return Err(Error::Unsupported(format!(
            "imgdiff: zlib parameters level {level}, memLevel {mem_level}, strategy {strategy}"
        )));
    }
    let hash_bits = mem_level as usize + 7;
    let (good_match, max_lazy, nice_match, max_chain) = CONFIG[level as usize - 1];
    let mut d = Deflater {
        data,
        base: 0,
        strstart: 0,
        filled: 0,
        block_start: 0,
        head: vec![0; 1 << hash_bits],
        prev: vec![0; WSIZE],
        hash_mask: (1 << hash_bits) - 1,
        hash_shift: hash_bits.div_ceil(MIN_MATCH),
        match_start: 0,
        prev_length: MIN_MATCH - 1,
        good_match,
        max_lazy,
        nice_match,
        max_chain,
        strategy,
        tables: Tables::new(),
        ltree: Tree::new(HEAP_SIZE),
        dtree: Tree::new(2 * D_CODES + 1),
        bltree: Tree::new(2 * BL_CODES + 1),
        heap: [0; HEAP_SIZE],
        heap_len: 0,
        heap_max: 0,
        depth: [0; HEAP_SIZE],
        bl_count: [0; MAX_BITS + 1],
        opt_len: 0,
        static_len: 0,
        syms: Vec::new(),
        sym_limit: (1usize << (mem_level + 6)) - 1,
        out: Vec::new(),
        bit_buf: 0,
        bit_count: 0,
    };
    d.init_block();
    match strategy {
        STRATEGY_HUFFMAN_ONLY => d.deflate_huff()?,
        STRATEGY_RLE => d.deflate_rle()?,
        _ if level <= 3 => d.deflate_fast()?,
        _ => d.deflate_slow()?,
    }
    Ok(d.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use purecrypto::hash::{Digest, Sha256};

    fn lcg(x: u32) -> u32 {
        x.wrapping_mul(1_103_515_245).wrapping_add(12345)
    }

    fn pattern(seed: u32, len: usize) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x = lcg(x);
                (x >> 16) as u8
            })
            .collect()
    }

    fn lines(prefix: &str, seed: u32, len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let (mut x, mut i) = (seed, 0);
        while out.len() < len {
            x = lcg(x);
            out.extend_from_slice(format!("{prefix} {i:05} {x:08x}\n").as_bytes());
            i += 1;
        }
        out.truncate(len);
        out
    }

    fn inputs() -> Vec<Vec<u8>> {
        let big = lines("big", 11, 150_000);
        let mut blocks = Vec::new();
        for i in 0..40u32 {
            blocks.extend(pattern(9 + i % 3, 2000 + (i as usize * 37) % 500));
        }
        vec![
            lines("zl", 7, 100_000),
            blocks,
            [
                &big[..],
                &pattern(12, 40_000),
                &[0u8; 70_000],
                &big[..90_000],
                &[0xaa; 5000],
                &pattern(12, 40_000)[..20_000],
            ]
            .concat(),
            Vec::new(),
            b"a".to_vec(),
            b"abcabc".to_vec(),
            vec![0; 300],
            pattern(13, 70_000),
        ]
    }

    /// `(level, memLevel, strategy, input, compressed length, SHA-256)` of
    /// the stream zlib 1.2.12 produces (python
    /// `zlib.compressobj(level, DEFLATED, -15, memLevel, strategy)`).
    const REFERENCE: &[(i32, i32, i32, usize, usize, &str)] = &[
        (
            1,
            8,
            0,
            0,
            46890,
            "c76d4bfb957681453839753418837c89321ad580bfd9ab2cba79703b9291083a",
        ),
        (
            2,
            8,
            0,
            0,
            46808,
            "c41f1804b64f293ab883957fcd390012019e198f07917de4a4a268137c7c0375",
        ),
        (
            3,
            8,
            0,
            0,
            46639,
            "1cce33c8376776606ad486ea61f7e0e81cb101e98dc507d0b4a8174defcfcf9f",
        ),
        (
            4,
            8,
            0,
            0,
            45291,
            "8dab1dd8ed5c99f3c2412283e3bbe03646603185d8f1dfd41892e1207fed91ff",
        ),
        (
            5,
            8,
            0,
            0,
            44168,
            "f78b33626c230ed8bf7a5a0fbc9bfe406d50c981e6a6262240fd6d41dbb9bfc9",
        ),
        (
            6,
            8,
            0,
            0,
            44168,
            "010a1e3e585bd96a510334c03e91d8b801d9612a6812f7ce43f41907bf674380",
        ),
        (
            7,
            8,
            0,
            0,
            44168,
            "010a1e3e585bd96a510334c03e91d8b801d9612a6812f7ce43f41907bf674380",
        ),
        (
            8,
            8,
            0,
            0,
            44166,
            "55a8ff3c46e1fef50ed3c7e2011750637c24cbcf10dd573b2d22dbc6258576fb",
        ),
        (
            9,
            8,
            0,
            0,
            44166,
            "55a8ff3c46e1fef50ed3c7e2011750637c24cbcf10dd573b2d22dbc6258576fb",
        ),
        (
            1,
            8,
            0,
            1,
            9295,
            "e18f88f462ec695261d998929f2ead93fbd539bc72f1a63549581d157e055a80",
        ),
        (
            2,
            8,
            0,
            1,
            9236,
            "38709e06b4b97571d0cb0516dde9292fa9fcd378c201400c7f2d6fe1ccee9a2e",
        ),
        (
            3,
            8,
            0,
            1,
            9176,
            "81d595b7b04cfc32fbdc1d2cc14bb45c2781c5fb77a02dd3e56990172370c379",
        ),
        (
            4,
            8,
            0,
            1,
            8477,
            "e1bc1f58b93660ec3d34666ea2c6c4ff4ee7e36aafbbdfd690c70489adc2f51c",
        ),
        (
            5,
            8,
            0,
            1,
            8474,
            "52c424deba064df2976bd0a4ee9488ab2a087ab9b8564a83b3ff00ff7c53e074",
        ),
        (
            6,
            8,
            0,
            1,
            8459,
            "7022c6073ea8d7feafdd664f13b3553aa8e8e2d67f83e19eec9e37a8ad845987",
        ),
        (
            7,
            8,
            0,
            1,
            8459,
            "7022c6073ea8d7feafdd664f13b3553aa8e8e2d67f83e19eec9e37a8ad845987",
        ),
        (
            8,
            8,
            0,
            1,
            8448,
            "8a96cc9160f59d3916492c8d8ff3cf8dd66447b37e7a1e40801149b17cffb776",
        ),
        (
            9,
            8,
            0,
            1,
            8448,
            "8a96cc9160f59d3916492c8d8ff3cf8dd66447b37e7a1e40801149b17cffb776",
        ),
        (
            1,
            8,
            0,
            2,
            170237,
            "c83700b8946f95bdcf74845d0a975f9bda898cde9ed4d0749a26cde021f8ba7f",
        ),
        (
            2,
            8,
            0,
            2,
            170297,
            "90e30e1c6c28eb06099a3dc1da21e754a1d342b0c93ebea474ce6f5145f26d88",
        ),
        (
            3,
            8,
            0,
            2,
            170143,
            "1338ad77d9cfd614ae4f58496b9cdf6a131f4145c66375b09851135dd5813054",
        ),
        (
            4,
            8,
            0,
            2,
            167026,
            "9de99e850a68a29df5e98764165a0e5b522bf90209abfbc73584b41c6d368757",
        ),
        (
            5,
            8,
            0,
            2,
            164720,
            "2319ca43575885c3c5d2766d4396c890c3db66691f2aa9c82db3563da57d1e7b",
        ),
        (
            6,
            8,
            0,
            2,
            164710,
            "d75a4a6acfc02cb68467818d34e3e1c51bd8f95f6cd2653fa6ea84b5b2fb4c99",
        ),
        (
            7,
            8,
            0,
            2,
            164705,
            "3ffe5d5455146a14fd1d1dd7adcd39dd477de59de6dfdb31f43281ef59f4fe92",
        ),
        (
            8,
            8,
            0,
            2,
            164704,
            "860197655396504089d671f4551109dda43bfdf7811bd13affd0408a507b2fdf",
        ),
        (
            9,
            8,
            0,
            2,
            164704,
            "860197655396504089d671f4551109dda43bfdf7811bd13affd0408a507b2fdf",
        ),
        (
            1,
            8,
            0,
            3,
            2,
            "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
        ),
        (
            2,
            8,
            0,
            3,
            2,
            "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
        ),
        (
            3,
            8,
            0,
            3,
            2,
            "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
        ),
        (
            4,
            8,
            0,
            3,
            2,
            "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
        ),
        (
            5,
            8,
            0,
            3,
            2,
            "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
        ),
        (
            6,
            8,
            0,
            3,
            2,
            "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
        ),
        (
            7,
            8,
            0,
            3,
            2,
            "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
        ),
        (
            8,
            8,
            0,
            3,
            2,
            "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
        ),
        (
            9,
            8,
            0,
            3,
            2,
            "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
        ),
        (
            1,
            8,
            0,
            4,
            3,
            "59fced9a2ff83dabdd7055cf3abd6c12b802e6397b6fba5b8251cdf95d2bc991",
        ),
        (
            2,
            8,
            0,
            4,
            3,
            "59fced9a2ff83dabdd7055cf3abd6c12b802e6397b6fba5b8251cdf95d2bc991",
        ),
        (
            3,
            8,
            0,
            4,
            3,
            "59fced9a2ff83dabdd7055cf3abd6c12b802e6397b6fba5b8251cdf95d2bc991",
        ),
        (
            4,
            8,
            0,
            4,
            3,
            "59fced9a2ff83dabdd7055cf3abd6c12b802e6397b6fba5b8251cdf95d2bc991",
        ),
        (
            5,
            8,
            0,
            4,
            3,
            "59fced9a2ff83dabdd7055cf3abd6c12b802e6397b6fba5b8251cdf95d2bc991",
        ),
        (
            6,
            8,
            0,
            4,
            3,
            "59fced9a2ff83dabdd7055cf3abd6c12b802e6397b6fba5b8251cdf95d2bc991",
        ),
        (
            7,
            8,
            0,
            4,
            3,
            "59fced9a2ff83dabdd7055cf3abd6c12b802e6397b6fba5b8251cdf95d2bc991",
        ),
        (
            8,
            8,
            0,
            4,
            3,
            "59fced9a2ff83dabdd7055cf3abd6c12b802e6397b6fba5b8251cdf95d2bc991",
        ),
        (
            9,
            8,
            0,
            4,
            3,
            "59fced9a2ff83dabdd7055cf3abd6c12b802e6397b6fba5b8251cdf95d2bc991",
        ),
        (
            1,
            8,
            0,
            5,
            8,
            "e64eba17064686395d4e106a2d24b911b1ef3fb15c638c4e87bffeac99354975",
        ),
        (
            2,
            8,
            0,
            5,
            8,
            "e64eba17064686395d4e106a2d24b911b1ef3fb15c638c4e87bffeac99354975",
        ),
        (
            3,
            8,
            0,
            5,
            8,
            "e64eba17064686395d4e106a2d24b911b1ef3fb15c638c4e87bffeac99354975",
        ),
        (
            4,
            8,
            0,
            5,
            8,
            "e64eba17064686395d4e106a2d24b911b1ef3fb15c638c4e87bffeac99354975",
        ),
        (
            5,
            8,
            0,
            5,
            8,
            "e64eba17064686395d4e106a2d24b911b1ef3fb15c638c4e87bffeac99354975",
        ),
        (
            6,
            8,
            0,
            5,
            8,
            "e64eba17064686395d4e106a2d24b911b1ef3fb15c638c4e87bffeac99354975",
        ),
        (
            7,
            8,
            0,
            5,
            8,
            "e64eba17064686395d4e106a2d24b911b1ef3fb15c638c4e87bffeac99354975",
        ),
        (
            8,
            8,
            0,
            5,
            8,
            "e64eba17064686395d4e106a2d24b911b1ef3fb15c638c4e87bffeac99354975",
        ),
        (
            9,
            8,
            0,
            5,
            8,
            "e64eba17064686395d4e106a2d24b911b1ef3fb15c638c4e87bffeac99354975",
        ),
        (
            1,
            8,
            0,
            6,
            8,
            "fb463b3393b59429c0d23a867ea5f10bb4726196ed05e73f0caa54382232c0f6",
        ),
        (
            2,
            8,
            0,
            6,
            8,
            "fb463b3393b59429c0d23a867ea5f10bb4726196ed05e73f0caa54382232c0f6",
        ),
        (
            3,
            8,
            0,
            6,
            8,
            "fb463b3393b59429c0d23a867ea5f10bb4726196ed05e73f0caa54382232c0f6",
        ),
        (
            4,
            8,
            0,
            6,
            7,
            "02191ee254f77c94a50cb1dd279e6f04882bc8e46001c1dd84bba4f7d29052e7",
        ),
        (
            5,
            8,
            0,
            6,
            7,
            "02191ee254f77c94a50cb1dd279e6f04882bc8e46001c1dd84bba4f7d29052e7",
        ),
        (
            6,
            8,
            0,
            6,
            7,
            "02191ee254f77c94a50cb1dd279e6f04882bc8e46001c1dd84bba4f7d29052e7",
        ),
        (
            7,
            8,
            0,
            6,
            7,
            "02191ee254f77c94a50cb1dd279e6f04882bc8e46001c1dd84bba4f7d29052e7",
        ),
        (
            8,
            8,
            0,
            6,
            7,
            "02191ee254f77c94a50cb1dd279e6f04882bc8e46001c1dd84bba4f7d29052e7",
        ),
        (
            9,
            8,
            0,
            6,
            7,
            "02191ee254f77c94a50cb1dd279e6f04882bc8e46001c1dd84bba4f7d29052e7",
        ),
        (
            1,
            8,
            0,
            7,
            70025,
            "51719c5157ddc29be33d5507222f17ef9547b3e0aa9bc047b1d611831fa827df",
        ),
        (
            2,
            8,
            0,
            7,
            70025,
            "ff3a8bd3eb4623d7c1a06afc273c9a2e17fb1b2ce2764a7a7ca501a08722a608",
        ),
        (
            3,
            8,
            0,
            7,
            70025,
            "ff3a8bd3eb4623d7c1a06afc273c9a2e17fb1b2ce2764a7a7ca501a08722a608",
        ),
        (
            4,
            8,
            0,
            7,
            70025,
            "18e5836f8582c450501fa5b83d0628503ab53cd7d8c47e96e413ae14e7fce83a",
        ),
        (
            5,
            8,
            0,
            7,
            70025,
            "18e5836f8582c450501fa5b83d0628503ab53cd7d8c47e96e413ae14e7fce83a",
        ),
        (
            6,
            8,
            0,
            7,
            70025,
            "18e5836f8582c450501fa5b83d0628503ab53cd7d8c47e96e413ae14e7fce83a",
        ),
        (
            7,
            8,
            0,
            7,
            70025,
            "18e5836f8582c450501fa5b83d0628503ab53cd7d8c47e96e413ae14e7fce83a",
        ),
        (
            8,
            8,
            0,
            7,
            70025,
            "18e5836f8582c450501fa5b83d0628503ab53cd7d8c47e96e413ae14e7fce83a",
        ),
        (
            9,
            8,
            0,
            7,
            70025,
            "18e5836f8582c450501fa5b83d0628503ab53cd7d8c47e96e413ae14e7fce83a",
        ),
        (
            1,
            8,
            1,
            0,
            46890,
            "c76d4bfb957681453839753418837c89321ad580bfd9ab2cba79703b9291083a",
        ),
        (
            6,
            8,
            1,
            0,
            39908,
            "5d2463175a9ffc9af7e97b70e2e6af01bf86486bb63442b30077b4c1a7b3eed3",
        ),
        (
            9,
            8,
            1,
            0,
            39911,
            "6f27362034f55dec05860e81df5e5e7afb8a79e5e495e70a60d15005a42acb5a",
        ),
        (
            1,
            8,
            2,
            0,
            53085,
            "3eb6f7423d619550e6ca932ca19a65d66f62f153a9631e16527222940cfc1ff9",
        ),
        (
            6,
            8,
            2,
            0,
            53085,
            "3eb6f7423d619550e6ca932ca19a65d66f62f153a9631e16527222940cfc1ff9",
        ),
        (
            9,
            8,
            2,
            0,
            53085,
            "3eb6f7423d619550e6ca932ca19a65d66f62f153a9631e16527222940cfc1ff9",
        ),
        (
            1,
            8,
            3,
            0,
            53087,
            "0fbb4ab5a47eb6ca26f57f4998f995e2cb2e208e9fd075d0c4d6be529186c65a",
        ),
        (
            6,
            8,
            3,
            0,
            53087,
            "0fbb4ab5a47eb6ca26f57f4998f995e2cb2e208e9fd075d0c4d6be529186c65a",
        ),
        (
            9,
            8,
            3,
            0,
            53087,
            "0fbb4ab5a47eb6ca26f57f4998f995e2cb2e208e9fd075d0c4d6be529186c65a",
        ),
        (
            1,
            8,
            4,
            0,
            64926,
            "41e05c1b706060fbf4d69469467a3e05341765351d7300b3036ee104559fb64c",
        ),
        (
            6,
            8,
            4,
            0,
            61362,
            "0956409f04fa1e894f93780fd31b15e3edafef3e2efc09bd19e3961260a8f454",
        ),
        (
            9,
            8,
            4,
            0,
            61360,
            "f93008dd770c677e4eaa13533b99007764e632642d9740fda834c4c09a43078f",
        ),
        (
            1,
            1,
            0,
            0,
            50924,
            "5fd3f75fca0c52d79f5375c2aa9c79c678a95c23266dfecd552780c7098b5692",
        ),
        (
            6,
            1,
            0,
            0,
            50158,
            "3648a7b71905a9ca51d1132f6d35ecc69274d097e9801288394ed3a84b532a1b",
        ),
        (
            9,
            1,
            0,
            0,
            49902,
            "b7ed34f01fb94a15f6a8aee5d2fc4ab6c7ac2005d5984d5816bd578ae1afbec6",
        ),
        (
            1,
            5,
            0,
            0,
            46818,
            "d9ab925a4e2e8d32cdcfb125ef9a016547aa80a43484309cde3013ef5d07178a",
        ),
        (
            6,
            5,
            0,
            0,
            44080,
            "f95a27a8ae7031252ce842d27367628a77ea5d9376dade386c2b6f87677b16a4",
        ),
        (
            9,
            5,
            0,
            0,
            44080,
            "bf7e516ba74cc2d558570059f1c808971bba85fefd687fa580d4c03d4f111942",
        ),
        (
            1,
            9,
            0,
            0,
            46960,
            "b8a21a090d9bd5c162bd52aa4531571926213a9da803c39f08cac2840dbb8808",
        ),
        (
            6,
            9,
            0,
            0,
            44261,
            "faecb67509f2107bd509066e01a566631442378ba0e3b3ce1d3413275ccbcad3",
        ),
        (
            9,
            9,
            0,
            0,
            44261,
            "302a7209a9b69daeae21454155008f78a3cdd0839c48df7c96351fa5ee4cf816",
        ),
        (
            1,
            8,
            1,
            1,
            9295,
            "e18f88f462ec695261d998929f2ead93fbd539bc72f1a63549581d157e055a80",
        ),
        (
            6,
            8,
            1,
            1,
            8453,
            "84a0df63057a7485ef3eab87c784ecb85fc9759e1b00d43fed57e2678b6dc09d",
        ),
        (
            9,
            8,
            1,
            1,
            8443,
            "9ac0d8cde5756388e38072d64db64cdf65102c5ccd4bed8008d2131da6c87e57",
        ),
        (
            1,
            8,
            2,
            1,
            89890,
            "70e3f87b08895b78d4abdb8cf5b1098c3e840f833689fe2fc9be7628c262989c",
        ),
        (
            6,
            8,
            2,
            1,
            89890,
            "70e3f87b08895b78d4abdb8cf5b1098c3e840f833689fe2fc9be7628c262989c",
        ),
        (
            9,
            8,
            2,
            1,
            89890,
            "70e3f87b08895b78d4abdb8cf5b1098c3e840f833689fe2fc9be7628c262989c",
        ),
        (
            1,
            8,
            3,
            1,
            89890,
            "70e3f87b08895b78d4abdb8cf5b1098c3e840f833689fe2fc9be7628c262989c",
        ),
        (
            6,
            8,
            3,
            1,
            89890,
            "70e3f87b08895b78d4abdb8cf5b1098c3e840f833689fe2fc9be7628c262989c",
        ),
        (
            9,
            8,
            3,
            1,
            89890,
            "70e3f87b08895b78d4abdb8cf5b1098c3e840f833689fe2fc9be7628c262989c",
        ),
        (
            1,
            8,
            4,
            1,
            9879,
            "2f17314678b0fd39570c8e991f35ba85507ceff89763d37b04d8afd122e7c571",
        ),
        (
            6,
            8,
            4,
            1,
            9007,
            "2cd6b0d4ec26bc91bc23f6b74b5ff3c7f271482feb1e7fd7a93e12072d59690f",
        ),
        (
            9,
            8,
            4,
            1,
            8998,
            "5f0c30086c519017a7b12559d82a02c62c3d4416973012cbebaf920cb679af8a",
        ),
        (
            1,
            1,
            0,
            1,
            93398,
            "67c169e8d0a2e4953e12dfba1703dcbaefcee9b83e318fafcbde935c8d715180",
        ),
        (
            6,
            1,
            0,
            1,
            8796,
            "f9dc6fd0d65194f9a37d161e5aa80cbd9c2d72c521c6601413b36098c5f03e4b",
        ),
        (
            9,
            1,
            0,
            1,
            8784,
            "d47845a1bc11a8c775deaae9a06db8f2c70ea90f8ff3ca19d9aa0789ebbb7e29",
        ),
        (
            1,
            5,
            0,
            1,
            9354,
            "46357dd74a7bc1fe4567e1b504baa88fa29711f61bb94ec9e9be196f91d1005e",
        ),
        (
            6,
            5,
            0,
            1,
            8439,
            "66458b5ae3a0710d834d158480118381514854a58cfa10344c9321bdf5a2f5b8",
        ),
        (
            9,
            5,
            0,
            1,
            8429,
            "f08fe49f8158a2413ff93f8b3f05b78498355950c9223eda5eb1910f114bc5d1",
        ),
        (
            1,
            9,
            0,
            1,
            9295,
            "e18f88f462ec695261d998929f2ead93fbd539bc72f1a63549581d157e055a80",
        ),
        (
            6,
            9,
            0,
            1,
            8459,
            "7022c6073ea8d7feafdd664f13b3553aa8e8e2d67f83e19eec9e37a8ad845987",
        ),
        (
            9,
            9,
            0,
            1,
            8448,
            "8a96cc9160f59d3916492c8d8ff3cf8dd66447b37e7a1e40801149b17cffb776",
        ),
        (
            1,
            8,
            1,
            2,
            170237,
            "c83700b8946f95bdcf74845d0a975f9bda898cde9ed4d0749a26cde021f8ba7f",
        ),
        (
            6,
            8,
            1,
            2,
            154611,
            "ca0727f9d1c192d201693eb87b3bf27526453ea5ee86e58fc2a795e4047ba984",
        ),
        (
            9,
            8,
            1,
            2,
            154664,
            "4bc93d228d0841915514dec1e051e7c184cf3ad799b193ab9bcf3a1f2616c37b",
        ),
        (
            1,
            8,
            2,
            2,
            201797,
            "7d3f3d5bdb1bf5d212439f450747ba29270a44dbcc81d6d617530707ff1f65f5",
        ),
        (
            6,
            8,
            2,
            2,
            201797,
            "7d3f3d5bdb1bf5d212439f450747ba29270a44dbcc81d6d617530707ff1f65f5",
        ),
        (
            9,
            8,
            2,
            2,
            201797,
            "7d3f3d5bdb1bf5d212439f450747ba29270a44dbcc81d6d617530707ff1f65f5",
        ),
        (
            1,
            8,
            3,
            2,
            191123,
            "c1ccd15d98e73a0fc5559878425cf7bed5cd197a3e9acecb3d36258223174953",
        ),
        (
            6,
            8,
            3,
            2,
            191123,
            "c1ccd15d98e73a0fc5559878425cf7bed5cd197a3e9acecb3d36258223174953",
        ),
        (
            9,
            8,
            3,
            2,
            191123,
            "c1ccd15d98e73a0fc5559878425cf7bed5cd197a3e9acecb3d36258223174953",
        ),
        (
            1,
            8,
            4,
            2,
            209766,
            "9a0e3cc54ca63e8c07847e868ae1e961bb8b4cd4c87bd3d07fb820ec91264fa0",
        ),
        (
            6,
            8,
            4,
            2,
            200536,
            "ac170d985ffb6ac3460b856e775892015cf038ef4d6a32f48f7bcb89bf2e0628",
        ),
        (
            9,
            8,
            4,
            2,
            200522,
            "cd1ca0788a7bb508feecd5e1b6ddbf96b462cb3a649c3f0ed2f955e48d4020f8",
        ),
        (
            1,
            1,
            0,
            2,
            179084,
            "82653bda8c348992d23480b71cb2b409e4c712d065262377f15e6f35caba6a2b",
        ),
        (
            6,
            1,
            0,
            2,
            176903,
            "4fe580b0182cce086f4345e6a0083fbd340d9de65519b7853a8cd7cfdb55d66c",
        ),
        (
            9,
            1,
            0,
            2,
            176284,
            "c4e6b63e149be671a052a175663caf87169e94ed8c2e56356df5963dd08072e1",
        ),
        (
            1,
            5,
            0,
            2,
            167947,
            "ccc07973d1c1b8e0d48aa88a2e7079e53c9b2f89f242282d2ce53b8069ef7f68",
        ),
        (
            6,
            5,
            0,
            2,
            161130,
            "56f57699990d785db453331c36534d2b3d5f5a9cb87023f1ffe8bef8aea8fb50",
        ),
        (
            9,
            5,
            0,
            2,
            161116,
            "da6a8865b9191c51b5d3cdb3bcbf5bc1c85e3f93f9b96ad7aeae5faa04285819",
        ),
        (
            1,
            9,
            0,
            2,
            173866,
            "0f76a20164f1b2d8331bee6179633031815c80d823ac3776c5c4b7dd7963dce9",
        ),
        (
            6,
            9,
            0,
            2,
            171248,
            "185e054a337a3f1e6dd28f1e433b02855aa357c9892e299b7349c6731739565f",
        ),
        (
            9,
            9,
            0,
            2,
            171240,
            "e00fe3185553ca5248540cac8c8bea27c4fddecf06b02a0e9ae8c2d4e394f08f",
        ),
        (
            1,
            8,
            1,
            7,
            70025,
            "51719c5157ddc29be33d5507222f17ef9547b3e0aa9bc047b1d611831fa827df",
        ),
        (
            6,
            8,
            1,
            7,
            70025,
            "4608b3b488a30a4a6e43a2502a36c820f6a1002e0814bd9e6a4ad490c30b192f",
        ),
        (
            9,
            8,
            1,
            7,
            70025,
            "4608b3b488a30a4a6e43a2502a36c820f6a1002e0814bd9e6a4ad490c30b192f",
        ),
        (
            1,
            8,
            2,
            7,
            70025,
            "4608b3b488a30a4a6e43a2502a36c820f6a1002e0814bd9e6a4ad490c30b192f",
        ),
        (
            6,
            8,
            2,
            7,
            70025,
            "4608b3b488a30a4a6e43a2502a36c820f6a1002e0814bd9e6a4ad490c30b192f",
        ),
        (
            9,
            8,
            2,
            7,
            70025,
            "4608b3b488a30a4a6e43a2502a36c820f6a1002e0814bd9e6a4ad490c30b192f",
        ),
        (
            1,
            8,
            3,
            7,
            70025,
            "4608b3b488a30a4a6e43a2502a36c820f6a1002e0814bd9e6a4ad490c30b192f",
        ),
        (
            6,
            8,
            3,
            7,
            70025,
            "4608b3b488a30a4a6e43a2502a36c820f6a1002e0814bd9e6a4ad490c30b192f",
        ),
        (
            9,
            8,
            3,
            7,
            70025,
            "4608b3b488a30a4a6e43a2502a36c820f6a1002e0814bd9e6a4ad490c30b192f",
        ),
        (
            1,
            8,
            4,
            7,
            70025,
            "51719c5157ddc29be33d5507222f17ef9547b3e0aa9bc047b1d611831fa827df",
        ),
        (
            6,
            8,
            4,
            7,
            70025,
            "18e5836f8582c450501fa5b83d0628503ab53cd7d8c47e96e413ae14e7fce83a",
        ),
        (
            9,
            8,
            4,
            7,
            70025,
            "18e5836f8582c450501fa5b83d0628503ab53cd7d8c47e96e413ae14e7fce83a",
        ),
        (
            1,
            1,
            0,
            7,
            72757,
            "3293ddca4c16710e1eca4cfffa272cf56781874b86c264db817d62fe74a4657a",
        ),
        (
            6,
            1,
            0,
            7,
            72755,
            "ea4764e758c7981cc183d8368a5fb1669fee62070e00056546f1fbf0657d07e0",
        ),
        (
            9,
            1,
            0,
            7,
            72755,
            "ea4764e758c7981cc183d8368a5fb1669fee62070e00056546f1fbf0657d07e0",
        ),
        (
            1,
            5,
            0,
            7,
            70175,
            "b4ba1a35d457fda5754ce4185714e0b86d221771c9df0794b65f6d40a405a673",
        ),
        (
            6,
            5,
            0,
            7,
            70175,
            "4feca471930c098354b0e91a96d2a59eedfd9d4ec2f8790d5c5688b9164ed67a",
        ),
        (
            9,
            5,
            0,
            7,
            70175,
            "4feca471930c098354b0e91a96d2a59eedfd9d4ec2f8790d5c5688b9164ed67a",
        ),
        (
            1,
            9,
            0,
            7,
            70015,
            "e155b406bb936592a04f13330d280e70c96a5b12aa6004be1ded818a5bf9d016",
        ),
        (
            6,
            9,
            0,
            7,
            70015,
            "6bccec93beff9a8477dabdfe212c59ebe19b595aec92b29b6baaa96834d44927",
        ),
        (
            9,
            9,
            0,
            7,
            70015,
            "6bccec93beff9a8477dabdfe212c59ebe19b595aec92b29b6baaa96834d44927",
        ),
    ];

    #[test]
    fn output_is_bit_identical_to_zlib() {
        let inputs = inputs();
        for &(level, mem, strategy, input, len, sha) in REFERENCE {
            let out = deflate(&inputs[input], level, mem, strategy).unwrap();
            let hex: String = Sha256::digest(&out)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(
                (out.len(), hex.as_str()),
                (len, sha),
                "level {level} memLevel {mem} strategy {strategy} input {input}"
            );
        }
    }

    #[test]
    fn unsupported_parameters_are_refused() {
        assert!(deflate(b"x", 0, 8, 0).is_err());
        assert!(deflate(b"x", 10, 8, 0).is_err());
        assert!(deflate(b"x", 6, 0, 0).is_err());
        assert!(deflate(b"x", 6, 8, 5).is_err());
        assert_eq!(deflate(b"", 6, 8, 0).unwrap(), [0x03, 0x00]);
    }
}
