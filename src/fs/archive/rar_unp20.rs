//! RAR 2.0/2.6 decompressor ("unpack20"): LZ77 with Huffman-coded
//! literals, lengths and distances over a 1 MiB window, plus the
//! "multimedia" mode in which up to four interleaved channels are coded as
//! Huffman symbols of the error of an adaptive linear predictor.

use super::rar_bits::{BitIn, Huff, Rd, Src, Window, corrupt};
use crate::Result;

/// RAR 2.x dictionaries go up to 1 MiB; later packers writing this method
/// never exceed 4 MiB.
const WINDOW: u64 = 0x40_0000;
const CHUNK: u64 = 64 * 1024;

const NC: usize = 298;
const DC: usize = 48;
const RC: usize = 28;
const BC: usize = 19;
const MC: usize = 257;

pub(super) const LEN_BASE: [u8; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
pub(super) const LEN_BITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const DIST_BASE: [u32; DC] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
const DIST_BITS: [u8; DC] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];
pub(super) const SHORT_BASE: [u8; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
pub(super) const SHORT_BITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// Predictor state of one audio channel.
#[derive(Clone, Copy, Default)]
struct Channel {
    weight: [i32; 5],
    delta: [i32; 4],
    last_delta: i32,
    error: [u32; 11],
    count: u32,
    last: i32,
}

pub(super) struct Unpack20 {
    win: Window,
    bits: BitIn,
    flushed: u64,
    end: u64,

    lit: Huff,
    dist: Huff,
    rep: Huff,
    audio: [Huff; 4],
    lengths: Vec<u8>,

    audio_block: bool,
    channels: usize,
    cur_channel: usize,
    channel_delta: i32,
    chan: [Channel; 4],

    old_dist: [u32; 4],
    old_at: usize,
    last_dist: u32,
    last_len: u32,
    need_tables: bool,
    finishing: bool,
}

impl Unpack20 {
    pub(super) fn new() -> Self {
        Self {
            win: Window::new(WINDOW),
            bits: BitIn::new(),
            flushed: 0,
            end: 0,
            lit: Huff::new(),
            dist: Huff::new(),
            rep: Huff::new(),
            audio: [Huff::new(), Huff::new(), Huff::new(), Huff::new()],
            lengths: vec![0; MC * 4],
            audio_block: false,
            channels: 1,
            cur_channel: 0,
            channel_delta: 0,
            chan: [Channel::default(); 4],
            old_dist: [0; 4],
            old_at: 0,
            last_dist: 0,
            last_len: 0,
            need_tables: true,
            finishing: false,
        }
    }

    pub(super) fn begin(&mut self, unp_size: u64, solid: bool) {
        if !solid {
            self.win = Window::new(WINDOW);
            self.audio_block = false;
            self.channels = 1;
            self.cur_channel = 0;
            self.channel_delta = 0;
            self.chan = [Channel::default(); 4];
            self.lengths.fill(0);
            self.old_dist = [0; 4];
            self.old_at = 0;
            self.last_dist = 0;
            self.last_len = 0;
            self.need_tables = true;
        }
        self.bits.reset();
        self.flushed = self.win.total;
        self.end = self.win.total.saturating_add(unp_size);
        self.finishing = false;
    }

    pub(super) fn run(&mut self, src: &mut dyn Src, out: &mut Vec<u8>) -> Result<bool> {
        let mut bits = std::mem::replace(&mut self.bits, BitIn::new());
        let res = self.run_inner(&mut Rd { b: &mut bits, src });
        self.bits = bits;
        let done = res?;
        let upto = self.win.total;
        self.win.extract(self.flushed, upto, out)?;
        self.flushed = upto;
        Ok(done)
    }

    fn run_inner(&mut self, rd: &mut Rd<'_>) -> Result<bool> {
        let stop = self.win.total.saturating_add(CHUNK);
        if self.need_tables {
            self.read_tables(rd)?;
            self.need_tables = false;
        }
        while self.win.total < self.end {
            if self.win.total >= stop {
                return Ok(false);
            }
            if rd.at_end()? {
                return Ok(true);
            }
            if self.audio_block {
                let sym = self.audio[self.cur_channel].decode(rd)?;
                if sym == 256 {
                    self.read_tables(rd)?;
                    continue;
                }
                let v = self.predict(sym as u8);
                self.win.put(v)?;
                self.cur_channel += 1;
                if self.cur_channel >= self.channels {
                    self.cur_channel = 0;
                }
                continue;
            }
            let sym = self.lit.decode(rd)? as usize;
            if sym < 256 {
                self.win.put(sym as u8)?;
            } else if sym > 269 {
                let n = (sym - 270).min(27);
                let mut len = LEN_BASE[n] as u32 + 3 + rd.bits(LEN_BITS[n] as u32)?;
                let d = (self.dist.decode(rd)? as usize).min(DC - 1);
                let dist = DIST_BASE[d] + 1 + rd.bits(DIST_BITS[d] as u32)?;
                if dist >= 0x2000 {
                    len += 1;
                    if dist >= 0x40000 {
                        len += 1;
                    }
                }
                self.copy(dist, len)?;
            } else if sym == 269 {
                self.read_tables(rd)?;
            } else if sym == 256 {
                self.copy(self.last_dist, self.last_len)?;
            } else if sym < 261 {
                let dist = self.old_dist[(self.old_at.wrapping_sub(sym - 256)) & 3];
                let n = (self.rep.decode(rd)? as usize).min(27);
                let mut len = LEN_BASE[n] as u32 + 2 + rd.bits(LEN_BITS[n] as u32)?;
                if dist >= 0x101 {
                    len += 1;
                    if dist >= 0x2000 {
                        len += 1;
                        if dist >= 0x40000 {
                            len += 1;
                        }
                    }
                }
                self.copy(dist, len)?;
            } else {
                let n = sym - 261;
                let dist = SHORT_BASE[n] as u32 + 1 + rd.bits(SHORT_BITS[n] as u32)?;
                self.copy(dist, 2)?;
            }
        }
        // The packer may announce new tables for the next solid member
        // after the last symbol of this one.
        if !self.finishing {
            self.finishing = true;
            if !rd.fewer_than(5)? {
                if self.audio_block {
                    if self.audio[self.cur_channel].decode(rd)? == 256 {
                        self.read_tables(rd)?;
                    }
                } else if self.lit.decode(rd)? == 269 {
                    self.read_tables(rd)?;
                }
            }
        }
        Ok(true)
    }

    fn copy(&mut self, dist: u32, len: u32) -> Result<()> {
        self.old_dist[self.old_at] = dist;
        self.old_at = (self.old_at + 1) & 3;
        self.last_dist = dist;
        self.last_len = len;
        if len == 0 {
            return Ok(());
        }
        if dist == 0 {
            return Err(corrupt("match before any distance was set"));
        }
        self.win.copy(dist as u64, len)
    }

    fn read_tables(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        self.audio_block = rd.bits(1)? != 0;
        if rd.bits(1)? == 0 {
            self.lengths.fill(0);
        }
        let size = if self.audio_block {
            self.channels = rd.bits(2)? as usize + 1;
            if self.cur_channel >= self.channels {
                self.cur_channel = 0;
            }
            #[cfg(test)]
            super::rar_bits::probe::hit("v20.audio_tables");
            MC * self.channels
        } else {
            NC + DC + RC
        };
        let mut pre = [0u8; BC];
        for l in pre.iter_mut() {
            *l = rd.bits(4)? as u8;
        }
        let mut code = Huff::new();
        code.build(&pre);
        let mut table = vec![0u8; size];
        let mut i = 0usize;
        while i < size {
            let sym = code.decode(rd)?;
            if sym < 16 {
                table[i] = (sym as u8 + self.lengths[i]) & 15;
                i += 1;
            } else if sym == 16 {
                let n = rd.bits(2)? + 3;
                if i == 0 {
                    return Err(corrupt("code length repeat with nothing to repeat"));
                }
                for _ in 0..n {
                    if i >= size {
                        break;
                    }
                    table[i] = table[i - 1];
                    i += 1;
                }
            } else {
                let n = if sym == 17 {
                    rd.bits(3)? + 3
                } else {
                    rd.bits(7)? + 11
                };
                i = (i + n as usize).min(size);
            }
        }
        if self.audio_block {
            for (c, h) in self.audio.iter_mut().enumerate().take(self.channels) {
                h.build(&table[c * MC..(c + 1) * MC]);
            }
        } else {
            self.lit.build(&table[..NC]);
            self.dist.build(&table[NC..NC + DC]);
            self.rep.build(&table[NC + DC..]);
        }
        self.lengths[..size].copy_from_slice(&table);
        Ok(())
    }

    /// Reconstruct one audio sample from its coded prediction error.
    fn predict(&mut self, coded: u8) -> u8 {
        let cross = self.channel_delta;
        let c = &mut self.chan[self.cur_channel];
        c.count = c.count.wrapping_add(1);
        c.delta[3] = c.delta[2];
        c.delta[2] = c.delta[1];
        c.delta[1] = c.last_delta - c.delta[0];
        c.delta[0] = c.last_delta;
        let sum = 8 * c.last
            + c.weight[0] * c.delta[0]
            + c.weight[1] * c.delta[1]
            + c.weight[2] * c.delta[2]
            + c.weight[3] * c.delta[3]
            + c.weight[4] * cross;
        let predicted = (sum >> 3) & 0xFF;
        let value = (predicted - coded as i32) & 0xFF;
        let err = (coded as i8 as i32) << 3;
        let terms = [
            err,
            err - c.delta[0],
            err + c.delta[0],
            err - c.delta[1],
            err + c.delta[1],
            err - c.delta[2],
            err + c.delta[2],
            err - c.delta[3],
            err + c.delta[3],
            err - cross,
            err + cross,
        ];
        for (acc, t) in c.error.iter_mut().zip(terms) {
            *acc = acc.wrapping_add(t.unsigned_abs());
        }
        c.last_delta = (value - c.last) as i8 as i32;
        self.channel_delta = c.last_delta;
        c.last = value;
        if c.count & 0x1F == 0 {
            let mut best = 0usize;
            for (i, &e) in c.error.iter().enumerate().skip(1) {
                if e < c.error[best] {
                    best = i;
                }
            }
            c.error = [0; 11];
            if best > 0 {
                let w = &mut c.weight[(best - 1) / 2];
                if best % 2 == 1 {
                    if *w >= -16 {
                        *w -= 1;
                    }
                } else if *w < 16 {
                    *w += 1;
                }
            }
        }
        value as u8
    }
}
