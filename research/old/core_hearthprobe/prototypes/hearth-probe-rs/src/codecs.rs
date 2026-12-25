//! Pure-Rust, zero-unsafe, strictly bounded decompression codecs for Stage 0 & Stage 1:
//!   - LZMA1 (ZIP Method 14 & raw `.lzma`)
//!   - XZ / LZMA2 (`.xz` container streams)
//!   - BZip2 (`BZh1..9` streams)
//!
//! All decoders enforce strict memory caps, step caps, and 100:1 compression-ratio
//! bomb guards, with zero `unsafe`, zero `.unwrap()`/`.expect()`, and zero panics
//! on adversarial/fuzzed inputs.

use crate::stage0::{MAX_COMPRESSION_RATIO, RATIO_MIN_OUTPUT_BYTES};

#[inline]
fn r_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn r_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn r_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn r_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let s = data.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

// ---------------------------------------------------------------------------
// LZMA1 Range Decoder & State Machine (Shared by ZIP Method 14, .lzma, and XZ/LZMA2)
// ---------------------------------------------------------------------------
struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        if data.len() < 5 || data[0] != 0 {
            return None;
        }
        let code = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        Some(Self {
            data,
            pos: 5,
            range: 0xFFFF_FFFF,
            code,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < 0x0100_0000 {
            self.range <<= 8;
            let b = self.data.get(self.pos).copied().unwrap_or(0) as u32;
            if self.pos < self.data.len() {
                self.pos += 1;
            }
            self.code = (self.code << 8) | b;
        }
    }

    #[inline]
    fn decode_bit(&mut self, prob: &mut u16) -> u32 {
        self.normalize();
        let bound = (self.range >> 11).wrapping_mul(*prob as u32);
        if self.code < bound {
            self.range = bound;
            *prob = prob.wrapping_add((2048u16.wrapping_sub(*prob)) >> 5);
            0
        } else {
            self.range = self.range.wrapping_sub(bound);
            self.code = self.code.wrapping_sub(bound);
            *prob = prob.wrapping_sub(*prob >> 5);
            1
        }
    }

    fn decode_direct_bits(&mut self, count: usize) -> u32 {
        let mut res = 0u32;
        for _ in 0..count {
            self.normalize();
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let t = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & t);
            res = (res << 1) | (t.wrapping_add(1));
        }
        res
    }

    fn decode_bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> u32 {
        let mut m = 1usize;
        for _ in 0..num_bits {
            let bit = self.decode_bit(&mut probs[m]) as usize;
            m = (m << 1) | bit;
        }
        (m - (1usize << num_bits)) as u32
    }

    fn decode_bit_tree_rev(&mut self, probs: &mut [u16], num_bits: usize) -> u32 {
        let mut m = 1usize;
        let mut sym = 0u32;
        for i in 0..num_bits {
            let bit = self.decode_bit(&mut probs[m]);
            m = (m << 1) | (bit as usize);
            sym |= bit << i;
        }
        sym
    }
}

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 16],
    mid: [[u16; 8]; 16],
    high: [u16; 256],
}

impl LenDecoder {
    fn new() -> Self {
        Self {
            choice: 1024,
            choice2: 1024,
            low: [[1024; 8]; 16],
            mid: [[1024; 8]; 16],
            high: [1024; 256],
        }
    }

    fn reset(&mut self) {
        self.choice = 1024;
        self.choice2 = 1024;
        self.low = [[1024; 8]; 16];
        self.mid = [[1024; 8]; 16];
        self.high = [1024; 256];
    }

    fn decode(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> usize {
        if rc.decode_bit(&mut self.choice) == 0 {
            rc.decode_bit_tree(&mut self.low[pos_state & 15], 3) as usize
        } else if rc.decode_bit(&mut self.choice2) == 0 {
            8 + rc.decode_bit_tree(&mut self.mid[pos_state & 15], 3) as usize
        } else {
            16 + rc.decode_bit_tree(&mut self.high, 8) as usize
        }
    }
}

struct Lzma1State {
    lc: usize,
    lp: usize,
    pb: usize,
    is_match: [[u16; 16]; 12],
    is_rep: [u16; 12],
    is_rep_g0: [u16; 12],
    is_rep_g1: [u16; 12],
    is_rep_g2: [u16; 12],
    is_rep0_long: [[u16; 16]; 12],
    pos_slot: [[u16; 64]; 4],
    pos_decoders: [u16; 115],
    align_decoder: [u16; 16],
    len_dec: LenDecoder,
    rep_len_dec: LenDecoder,
    lit_probs: Vec<u16>,
    state: usize,
    rep0: usize,
    rep1: usize,
    rep2: usize,
    rep3: usize,
    initialized_props: bool,
}

impl Lzma1State {
    fn new() -> Self {
        Self {
            lc: 3,
            lp: 0,
            pb: 2,
            is_match: [[1024u16; 16]; 12],
            is_rep: [1024u16; 12],
            is_rep_g0: [1024u16; 12],
            is_rep_g1: [1024u16; 12],
            is_rep_g2: [1024u16; 12],
            is_rep0_long: [[1024u16; 16]; 12],
            pos_slot: [[1024u16; 64]; 4],
            pos_decoders: [1024u16; 115],
            align_decoder: [1024u16; 16],
            len_dec: LenDecoder::new(),
            rep_len_dec: LenDecoder::new(),
            lit_probs: Vec::new(),
            state: 0,
            rep0: 0,
            rep1: 0,
            rep2: 0,
            rep3: 0,
            initialized_props: false,
        }
    }

    fn set_props(&mut self, props_byte: u8) -> bool {
        if props_byte >= 225 {
            return false;
        }
        let lc = (props_byte % 9) as usize;
        let rem = props_byte / 9;
        let lp = (rem % 5) as usize;
        let pb = (rem / 5) as usize;
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 8 {
            return false;
        }
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        self.initialized_props = true;
        self.reset_state();
        true
    }

    fn reset_state(&mut self) {
        self.is_match = [[1024u16; 16]; 12];
        self.is_rep = [1024u16; 12];
        self.is_rep_g0 = [1024u16; 12];
        self.is_rep_g1 = [1024u16; 12];
        self.is_rep_g2 = [1024u16; 12];
        self.is_rep0_long = [[1024u16; 16]; 12];
        self.pos_slot = [[1024u16; 64]; 4];
        self.pos_decoders = [1024u16; 115];
        self.align_decoder = [1024u16; 16];
        self.len_dec.reset();
        self.rep_len_dec.reset();
        let needed = 0x300usize << (self.lc + self.lp);
        self.lit_probs.clear();
        self.lit_probs.resize(needed, 1024u16);
        self.state = 0;
        self.rep0 = 0;
        self.rep1 = 0;
        self.rep2 = 0;
        self.rep3 = 0;
    }

    fn decode_chunk(
        &mut self,
        stream: &[u8],
        out: &mut Vec<u8>,
        target_len: usize,
        dict_size: usize,
        dict_start: usize,
        has_exact_size: bool,
    ) -> bool {
        if !self.initialized_props {
            return false;
        }
        let Some(mut rc) = RangeDecoder::new(stream) else {
            return false;
        };
        let pos_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        let to_produce = target_len.saturating_sub(out.len());
        let max_steps = to_produce.saturating_mul(2).max(4096);
        let mut steps = 0usize;

        while out.len() < target_len && steps < max_steps {
            steps += 1;
            let dict_pos = out.len().saturating_sub(dict_start);
            let pos_state = dict_pos & pos_mask;

            if rc.decode_bit(&mut self.is_match[self.state][pos_state]) == 0 {
                let prev_byte = if dict_pos == 0 {
                    0usize
                } else {
                    out.last().copied().unwrap_or(0) as usize
                };
                let lit_state = ((dict_pos & lp_mask) << self.lc) + (prev_byte >> (8 - self.lc));
                let base = lit_state * 0x300;
                let mut sym = 1usize;
                if self.state >= 7 {
                    let Some(rel_idx) = dict_pos.checked_sub(self.rep0 + 1) else {
                        return false;
                    };
                    let Some(&mb) = out.get(dict_start + rel_idx) else {
                        return false;
                    };
                    let mut match_byte = mb as usize;
                    while sym < 0x100 {
                        let match_bit = (match_byte >> 7) & 1;
                        match_byte <<= 1;
                        let idx = base + ((1 + match_bit) << 8) + sym;
                        let Some(prob) = self.lit_probs.get_mut(idx) else {
                            return false;
                        };
                        let bit = rc.decode_bit(prob) as usize;
                        sym = (sym << 1) | bit;
                        if match_bit != bit {
                            break;
                        }
                    }
                }
                while sym < 0x100 {
                    let Some(prob) = self.lit_probs.get_mut(base + sym) else {
                        return false;
                    };
                    let bit = rc.decode_bit(prob) as usize;
                    sym = (sym << 1) | bit;
                }
                out.push((sym & 0xFF) as u8);
                self.state = match self.state {
                    0..=3 => 0,
                    4..=9 => self.state - 3,
                    _ => self.state - 6,
                };
            } else {
                let len: usize;
                if rc.decode_bit(&mut self.is_rep[self.state]) == 1 {
                    if rc.decode_bit(&mut self.is_rep_g0[self.state]) == 0 {
                        if rc.decode_bit(&mut self.is_rep0_long[self.state][pos_state]) == 0 {
                            self.state = if self.state < 7 { 9 } else { 11 };
                            let Some(rel_idx) = dict_pos.checked_sub(self.rep0 + 1) else {
                                return false;
                            };
                            let Some(&b) = out.get(dict_start + rel_idx) else {
                                return false;
                            };
                            out.push(b);
                            continue;
                        }
                    } else {
                        let dist = if rc.decode_bit(&mut self.is_rep_g1[self.state]) == 0 {
                            self.rep1
                        } else {
                            let d = if rc.decode_bit(&mut self.is_rep_g2[self.state]) == 0 {
                                self.rep2
                            } else {
                                let tmp = self.rep3;
                                self.rep3 = self.rep2;
                                tmp
                            };
                            self.rep2 = self.rep1;
                            d
                        };
                        self.rep1 = self.rep0;
                        self.rep0 = dist;
                    }
                    len = self.rep_len_dec.decode(&mut rc, pos_state) + 2;
                    self.state = if self.state < 7 { 8 } else { 11 };
                } else {
                    self.rep3 = self.rep2;
                    self.rep2 = self.rep1;
                    self.rep1 = self.rep0;
                    len = self.len_dec.decode(&mut rc, pos_state) + 2;
                    self.state = if self.state < 7 { 7 } else { 10 };
                    let len_to_pos = (len - 2).min(3);
                    let ps = rc.decode_bit_tree(&mut self.pos_slot[len_to_pos], 6) as usize;
                    if ps >= 4 {
                        let num_direct = (ps >> 1) - 1;
                        let mut dist = (2 | (ps & 1)) << num_direct;
                        if ps < 14 {
                            let start = dist.saturating_sub(ps);
                            let Some(sub) = self.pos_decoders.get_mut(start..) else {
                                return false;
                            };
                            dist += rc.decode_bit_tree_rev(sub, num_direct) as usize;
                        } else {
                            dist += (rc.decode_direct_bits(num_direct - 4) as usize) << 4;
                            dist += rc.decode_bit_tree_rev(&mut self.align_decoder, 4) as usize;
                            if dist == 0xFFFF_FFFF {
                                // End-of-payload marker
                                break;
                            }
                        }
                        self.rep0 = dist;
                    } else {
                        self.rep0 = ps;
                    }
                }
                if self.rep0 >= dict_size || self.rep0 >= dict_pos {
                    if !has_exact_size && !out.is_empty() {
                        break;
                    }
                    return false;
                }
                let copy_len = len.min(target_len.saturating_sub(out.len()));
                for _ in 0..copy_len {
                    let cur_dict_pos = out.len().saturating_sub(dict_start);
                    let Some(rel_idx) = cur_dict_pos.checked_sub(self.rep0 + 1) else {
                        return false;
                    };
                    let Some(&b) = out.get(dict_start + rel_idx) else {
                        return false;
                    };
                    out.push(b);
                }
            }
        }
        true
    }
}

/// Bounded pure-Rust ZIP Method 14 LZMA1 decoder.
pub fn decode_zip_method14_lzma(
    comp_data: &[u8],
    uncomp_hint: Option<usize>,
    max_output: usize,
) -> (Option<Vec<u8>>, Option<String>) {
    if comp_data.len() < 14 {
        return (None, None);
    }
    let props_size = r_u16_le(comp_data, 2).unwrap_or(0) as usize;
    if props_size != 5 || comp_data.len() < 4 + props_size + 5 {
        return (None, None);
    }
    let mut lzma = Lzma1State::new();
    if !lzma.set_props(comp_data[4]) {
        return (None, None);
    }
    let dict_size = r_u32_le(comp_data, 5).unwrap_or(4096).clamp(4096, 8 * 1024 * 1024) as usize;
    let stream = &comp_data[9..];
    let target_len = uncomp_hint.unwrap_or(max_output).min(max_output);
    let comp_len = comp_data.len().max(1) as f64;

    let mut out = Vec::with_capacity(target_len.min(65536));
    if !lzma.decode_chunk(stream, &mut out, target_len, dict_size, 0, uncomp_hint.is_some()) || out.is_empty() {
        return (None, None);
    }
    if out.len() >= RATIO_MIN_OUTPUT_BYTES && (out.len() as f64 / comp_len) > MAX_COMPRESSION_RATIO {
        return (None, Some("archive:ratio_exceeded:lzma".to_string()));
    }
    (Some(out), None)
}

/// Bounded pure-Rust LZMA-Alone (`.lzma`, 13-byte header) decoder.
pub fn decode_lzma_alone_bounded(
    comp_data: &[u8],
    max_output: usize,
) -> (Option<Vec<u8>>, Option<String>) {
    if comp_data.len() < 18 || max_output == 0 {
        return (None, None);
    }
    let mut lzma = Lzma1State::new();
    if !lzma.set_props(comp_data[0]) {
        return (None, None);
    }
    let dict_size = r_u32_le(comp_data, 1).unwrap_or(4096).clamp(4096, 8 * 1024 * 1024) as usize;
    let raw_uncomp = r_u64_le(comp_data, 5).unwrap_or(u64::MAX);
    let comp_len = comp_data.len().max(1) as f64;
    if raw_uncomp != u64::MAX
        && raw_uncomp >= RATIO_MIN_OUTPUT_BYTES as u64
        && (raw_uncomp as f64 / comp_len) > MAX_COMPRESSION_RATIO
    {
        return (None, Some("archive:ratio_exceeded:lzma".to_string()));
    }
    let (target_len, has_exact) = if raw_uncomp == u64::MAX {
        (max_output, false)
    } else {
        ((raw_uncomp as usize).min(max_output), raw_uncomp <= max_output as u64)
    };
    let mut out = Vec::with_capacity(target_len.min(65536));
    if !lzma.decode_chunk(&comp_data[13..], &mut out, target_len, dict_size, 0, has_exact) || out.is_empty() {
        return (None, None);
    }
    if out.len() >= RATIO_MIN_OUTPUT_BYTES && (out.len() as f64 / comp_len) > MAX_COMPRESSION_RATIO {
        return (None, Some("archive:ratio_exceeded:lzma".to_string()));
    }
    (Some(out), None)
}

// ---------------------------------------------------------------------------
// Bounded Pure-Rust XZ / LZMA2 Decoder (Zero-Unsafe, Fuzz-Safe)
// ---------------------------------------------------------------------------
fn read_xz_vli(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut num = 0u64;
    for i in 0..9 {
        let &b = data.get(*pos)?;
        *pos += 1;
        num |= ((b & 0x7F) as u64) << (i * 7);
        if (b & 0x80) == 0 {
            return Some(num);
        }
    }
    None
}

fn decode_lzma2_block(
    stream: &[u8],
    dict_size: usize,
    out: &mut Vec<u8>,
    max_output: usize,
    comp_total_len: usize,
) -> Result<usize, String> {
    let mut pos = 0usize;
    let mut lzma = Lzma1State::new();
    let mut dict_start = out.len();
    let denom = comp_total_len.max(1) as f64;
    let mut chunks = 0usize;

    while pos < stream.len() && chunks < 2048 {
        chunks += 1;
        let ctrl = stream[pos];
        pos += 1;
        if ctrl == 0x00 {
            return Ok(pos);
        }

        if ctrl == 0x01 || ctrl == 0x02 {
            // Uncompressed chunk
            if ctrl == 0x01 {
                dict_start = out.len();
                lzma.reset_state();
            }
            let Some(u_minus_1) = r_u16_be(stream, pos) else {
                return Err("truncated_uncomp".to_string());
            };
            pos += 2;
            let u_len = (u_minus_1 as usize) + 1;
            let Some(raw) = stream.get(pos..pos.saturating_add(u_len)) else {
                return Err("truncated_uncomp_body".to_string());
            };
            pos += u_len;
            let rem = max_output.saturating_sub(out.len());
            let take = u_len.min(rem);
            out.extend_from_slice(&raw[..take]);
            if out.len() >= RATIO_MIN_OUTPUT_BYTES && (out.len() as f64 / denom) > MAX_COMPRESSION_RATIO {
                return Err("archive:ratio_exceeded:xz".to_string());
            }
            if out.len() >= max_output {
                return Ok(pos);
            }
            continue;
        }

        if (ctrl & 0x80) == 0 {
            return Err("invalid_lzma2_ctrl".to_string());
        }

        // LZMA compressed chunk
        let reset_mode = (ctrl >> 5) & 3;
        let Some(u_lo) = r_u16_be(stream, pos) else {
            return Err("truncated_lzma_hdr".to_string());
        };
        let Some(c_lo) = r_u16_be(stream, pos + 2) else {
            return Err("truncated_lzma_hdr".to_string());
        };
        pos += 4;
        let uncomp_len = ((((ctrl & 0x1F) as usize) << 16) | (u_lo as usize)) + 1;
        let comp_len = (c_lo as usize) + 1;

        if reset_mode == 3 {
            dict_start = out.len();
        }
        if reset_mode >= 2 {
            let Some(&pbyte) = stream.get(pos) else {
                return Err("truncated_props".to_string());
            };
            pos += 1;
            if !lzma.set_props(pbyte) {
                return Err("invalid_props".to_string());
            }
        } else if reset_mode == 1 {
            if !lzma.initialized_props {
                return Err("missing_props".to_string());
            }
            lzma.reset_state();
        }

        let Some(comp_slice) = stream.get(pos..pos.saturating_add(comp_len)) else {
            return Err("truncated_comp_chunk".to_string());
        };
        pos += comp_len;

        let expected_after = out.len().saturating_add(uncomp_len);
        if expected_after >= RATIO_MIN_OUTPUT_BYTES
            && (expected_after as f64 / denom) > MAX_COMPRESSION_RATIO
        {
            return Err("archive:ratio_exceeded:xz".to_string());
        }

        let capped_target = expected_after.min(max_output);
        let exact = expected_after <= max_output;
        if !lzma.decode_chunk(comp_slice, out, capped_target, dict_size, dict_start, exact) {
            return Err("lzma2_decode_fail".to_string());
        }
        if out.len() >= RATIO_MIN_OUTPUT_BYTES && (out.len() as f64 / denom) > MAX_COMPRESSION_RATIO {
            return Err("archive:ratio_exceeded:xz".to_string());
        }
        if out.len() >= max_output {
            return Ok(pos);
        }
    }
    Ok(pos)
}

/// Bounded pure-Rust XZ (`.xz`) container decompressor (supports LZMA2 blocks).
pub fn decode_xz_bounded(
    data: &[u8],
    max_output: usize,
) -> (Option<Vec<u8>>, Option<String>) {
    if data.len() < 24 || max_output == 0 || &data[0..6] != b"\xfd7zXZ\x00" {
        return (None, None);
    }
    let check_type = data[7] & 0x0F;
    let check_size: usize = match check_type {
        0 => 0,
        1 => 4,  // CRC32
        4 => 8,  // CRC64
        10 => 32, // SHA-256
        _ => return (None, None),
    };

    let mut pos = 12usize;
    let mut out = Vec::new();
    let mut blocks = 0usize;

    while pos < data.len() && blocks < 32 && out.len() < max_output {
        blocks += 1;
        let hdr_size_byte = data[pos];
        if hdr_size_byte == 0x00 {
            break; // Stream Index reached
        }
        let hdr_size = (hdr_size_byte as usize + 1) * 4;
        if hdr_size < 8 || pos.saturating_add(hdr_size) > data.len() {
            break;
        }
        let block_flags = data[pos + 1];
        let num_filters = ((block_flags & 0x03) as usize) + 1;
        let mut hpos = pos + 2;
        let hdr_end = pos + hdr_size - 4; // exclude 4-byte header CRC32

        if (block_flags & 0x40) != 0 && read_xz_vli(data, &mut hpos).is_none() {
            break;
        }
        if (block_flags & 0x80) != 0 {
            if let Some(u_sz) = read_xz_vli(data, &mut hpos) {
                let denom = data.len().max(1) as f64;
                if u_sz >= RATIO_MIN_OUTPUT_BYTES as u64 && (u_sz as f64 / denom) > MAX_COMPRESSION_RATIO {
                    return (None, Some("archive:ratio_exceeded:xz".to_string()));
                }
            } else {
                break;
            }
        }

        let mut lzma2_dict_size: Option<usize> = None;
        for _ in 0..num_filters {
            if hpos >= hdr_end {
                break;
            }
            let Some(fid) = read_xz_vli(data, &mut hpos) else {
                break;
            };
            let Some(plen) = read_xz_vli(data, &mut hpos) else {
                break;
            };
            let plen = plen as usize;
            if hpos.saturating_add(plen) > hdr_end {
                break;
            }
            if fid == 0x21 && plen == 1 {
                let bits = data[hpos] & 0x3F;
                let ds = if bits >= 40 {
                    8 * 1024 * 1024
                } else {
                    (((2usize | ((bits & 1) as usize)) << ((bits / 2) + 11)) as usize)
                        .clamp(4096, 8 * 1024 * 1024)
                };
                lzma2_dict_size = Some(ds);
            }
            hpos += plen;
        }

        let Some(dict_size) = lzma2_dict_size else {
            break;
        };

        let body_start = pos + hdr_size;
        if body_start >= data.len() {
            break;
        }
        match decode_lzma2_block(&data[body_start..], dict_size, &mut out, max_output, data.len()) {
            Ok(consumed) => {
                if out.len() >= max_output {
                    return (
                        Some(out),
                        Some(format!("archive:member_size_capped:{max_output}")),
                    );
                }
                let padded = (consumed.saturating_add(3)) & !3;
                let next = body_start.saturating_add(padded).saturating_add(check_size);
                if next <= pos || next > data.len() {
                    break;
                }
                pos = next;
            }
            Err(e) if e.starts_with("archive:") => {
                return (None, Some(e));
            }
            Err(_) => {
                break;
            }
        }
    }

    if out.is_empty() {
        (None, None)
    } else {
        (Some(out), None)
    }
}

// ---------------------------------------------------------------------------
// Bounded Pure-Rust BZip2 Decoder (`BZh1..9`, Zero-Unsafe, Fuzz-Safe)
// ---------------------------------------------------------------------------
struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn fill(&mut self, need: u32) -> bool {
        while self.bit_cnt < need && self.byte_pos < self.data.len() {
            self.bit_buf = (self.bit_buf << 8) | (self.data[self.byte_pos] as u64);
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
        self.bit_cnt >= need
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        if !self.fill(n) {
            return None;
        }
        self.bit_cnt -= n;
        let mask = if n == 32 { u32::MAX as u64 } else { (1u64 << n) - 1 };
        Some(((self.bit_buf >> self.bit_cnt) & mask) as u32)
    }

    #[inline]
    fn read_bit(&mut self) -> Option<u32> {
        self.read_bits(1)
    }
}

struct Bz2HuffTable {
    min_len: usize,
    max_len: usize,
    limit: [i32; 22],
    base: [i32; 22],
    perm: [u16; 258],
}

impl Bz2HuffTable {
    fn build(lengths: &[u8]) -> Option<Self> {
        let alpha_size = lengths.len();
        if alpha_size == 0 || alpha_size > 258 {
            return None;
        }
        let mut min_len = 20usize;
        let mut max_len = 1usize;
        for &l in lengths {
            let lu = l as usize;
            if lu == 0 || lu > 20 {
                return None;
            }
            if lu < min_len {
                min_len = lu;
            }
            if lu > max_len {
                max_len = lu;
            }
        }
        let mut perm = [0u16; 258];
        let mut pp = 0usize;
        for len in min_len..=max_len {
            for (sym, &l) in lengths.iter().enumerate() {
                if l as usize == len {
                    perm[pp] = sym as u16;
                    pp += 1;
                }
            }
        }
        let mut base = [0i32; 22];
        let mut limit = [0i32; 22];
        for &l in lengths {
            base[(l as usize) + 1] += 1;
        }
        for i in 1..22 {
            base[i] += base[i - 1];
        }
        let mut vec = 0i32;
        for i in min_len..=max_len {
            vec += base[i + 1] - base[i];
            limit[i] = vec - 1;
            vec <<= 1;
        }
        for i in (min_len + 1)..=max_len {
            base[i] = ((limit[i - 1] + 1) << 1) - base[i];
        }
        Some(Self {
            min_len,
            max_len,
            limit,
            base,
            perm,
        })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Option<usize> {
        let mut zn = self.min_len;
        let mut zvec = br.read_bits(zn as u32)? as i32;
        while zvec > self.limit[zn] {
            zn += 1;
            if zn > self.max_len {
                return None;
            }
            let b = br.read_bit()? as i32;
            zvec = (zvec << 1) | b;
        }
        let idx = zvec - self.base[zn];
        if idx < 0 || (idx as usize) >= 258 {
            return None;
        }
        Some(self.perm[idx as usize] as usize)
    }
}

/// Bounded pure-Rust BZip2 (`BZh1..9`) decompressor.
pub fn decode_bz2_bounded(
    data: &[u8],
    max_output: usize,
) -> (Option<Vec<u8>>, Option<String>) {
    if data.len() < 14 || max_output == 0 || &data[0..3] != b"BZh" {
        return (None, None);
    }
    let lvl = data[3];
    if !(b'1'..=b'9').contains(&lvl) {
        return (None, None);
    }
    let block_cap = ((lvl - b'0') as usize) * 100_000;
    let max_bwt_len = block_cap.min(max_output.saturating_add(4096)).min(900_000);
    let denom = data.len().max(1) as f64;

    let mut br = BitReader::new(&data[4..]);
    let mut out = Vec::new();
    let mut blocks = 0usize;

    while blocks < 16 && out.len() < max_output {
        blocks += 1;
        let Some(hi) = br.read_bits(24) else { break };
        let Some(lo) = br.read_bits(24) else { break };
        let magic = ((hi as u64) << 24) | (lo as u64);
        if magic == 0x1772_4538_5090 {
            break; // End of BZip2 stream
        }
        if magic != 0x3141_5926_5359 {
            return (None, None);
        }

        // Skip 32-bit block CRC
        if br.read_bits(32).is_none() {
            return (None, None);
        }
        let Some(randomized) = br.read_bit() else {
            return (None, None);
        };
        if randomized != 0 {
            return (None, None);
        }
        let Some(orig_ptr) = br.read_bits(24).map(|v| v as usize) else {
            return (None, None);
        };

        // Symbol bitmap
        let Some(in_use_16) = br.read_bits(16) else {
            return (None, None);
        };
        let mut seq_to_unseq = Vec::with_capacity(256);
        for i in 0..16u32 {
            if (in_use_16 & (1 << (15 - i))) != 0 {
                let Some(chunk) = br.read_bits(16) else {
                    return (None, None);
                };
                for j in 0..16u32 {
                    if (chunk & (1 << (15 - j))) != 0 {
                        seq_to_unseq.push((i * 16 + j) as u8);
                    }
                }
            }
        }
        if seq_to_unseq.is_empty() {
            return (None, None);
        }
        let alpha_size = seq_to_unseq.len() + 2;
        let eob = alpha_size - 1;

        let Some(n_groups) = br.read_bits(3).map(|v| v as usize) else {
            return (None, None);
        };
        let Some(n_selectors) = br.read_bits(15).map(|v| v as usize) else {
            return (None, None);
        };
        if !(2..=6).contains(&n_groups) || n_selectors == 0 || n_selectors > 32768 {
            return (None, None);
        }

        // Selector MTF list
        let mut sel_mtf = [0u8; 6];
        for (i, slot) in sel_mtf.iter_mut().enumerate().take(n_groups) {
            *slot = i as u8;
        }
        let mut selectors = Vec::with_capacity(n_selectors);
        for _ in 0..n_selectors {
            let mut j = 0usize;
            while br.read_bit() == Some(1) {
                j += 1;
                if j >= n_groups {
                    return (None, None);
                }
            }
            let tmp = sel_mtf[j];
            for k in (1..=j).rev() {
                sel_mtf[k] = sel_mtf[k - 1];
            }
            sel_mtf[0] = tmp;
            selectors.push(tmp);
        }

        // Huffman code lengths
        let mut tables = Vec::with_capacity(n_groups);
        for _ in 0..n_groups {
            let Some(mut curr) = br.read_bits(5).map(|v| v as i32) else {
                return (None, None);
            };
            let mut lens = Vec::with_capacity(alpha_size);
            for _ in 0..alpha_size {
                let mut steps = 0usize;
                while br.read_bit() == Some(1) {
                    steps += 1;
                    if steps > 40 {
                        return (None, None);
                    }
                    let Some(dir) = br.read_bit() else {
                        return (None, None);
                    };
                    if dir == 0 {
                        curr += 1;
                    } else {
                        curr -= 1;
                    }
                    if !(1..=20).contains(&curr) {
                        return (None, None);
                    }
                }
                if !(1..=20).contains(&curr) {
                    return (None, None);
                }
                lens.push(curr as u8);
            }
            let Some(tbl) = Bz2HuffTable::build(&lens) else {
                return (None, None);
            };
            tables.push(tbl);
        }

        // Decode MTF + RLE1 symbols into BWT buffer
        let mut mtf: Vec<u8> = seq_to_unseq;
        let mut bwt: Vec<u8> = Vec::new();
        let mut group_idx = 0usize;
        let mut group_pos = 0usize;
        let mut cur_tbl_idx = selectors[0] as usize;

        let mut next_sym = |br: &mut BitReader<'_>| -> Option<usize> {
            if group_pos == 0 {
                if group_idx >= selectors.len() {
                    return None;
                }
                cur_tbl_idx = selectors[group_idx] as usize;
                group_idx += 1;
                group_pos = 50;
            }
            group_pos -= 1;
            tables.get(cur_tbl_idx)?.decode(br)
        };

        let Some(mut sym) = next_sym(&mut br) else {
            return (None, None);
        };
        while sym != eob {
            if sym == 0 || sym == 1 {
                // RUNA / RUNB bijective base-2 run
                let mut run = 0usize;
                let mut mult = 1usize;
                while sym == 0 || sym == 1 {
                    let add = if sym == 0 { mult } else { mult.saturating_mul(2) };
                    run = run.saturating_add(add);
                    if run > max_bwt_len {
                        if max_bwt_len >= RATIO_MIN_OUTPUT_BYTES
                            && (run as f64 / denom) > MAX_COMPRESSION_RATIO
                        {
                            return (None, Some("archive:ratio_exceeded:bz2".to_string()));
                        }
                        return (None, None);
                    }
                    mult = mult.saturating_mul(2);
                    let Some(ns) = next_sym(&mut br) else {
                        return (None, None);
                    };
                    sym = ns;
                }
                let ch = mtf[0];
                if bwt.len().saturating_add(run) > max_bwt_len {
                    if bwt.len().saturating_add(run) >= RATIO_MIN_OUTPUT_BYTES
                        && (bwt.len().saturating_add(run) as f64 / denom) > MAX_COMPRESSION_RATIO
                    {
                        return (None, Some("archive:ratio_exceeded:bz2".to_string()));
                    }
                    return (None, None);
                }
                bwt.resize(bwt.len() + run, ch);
            } else {
                let idx = sym - 1;
                if idx >= mtf.len() {
                    return (None, None);
                }
                let ch = mtf[idx];
                mtf.copy_within(0..idx, 1);
                mtf[0] = ch;
                if bwt.len() >= max_bwt_len {
                    return (None, None);
                }
                bwt.push(ch);
                let Some(ns) = next_sym(&mut br) else {
                    return (None, None);
                };
                sym = ns;
            }
        }

        if orig_ptr >= bwt.len() {
            return (None, None);
        }

        // Inverse BWT (O(n), zero-unsafe)
        let n = bwt.len();
        let mut counts = [0u32; 256];
        for &b in &bwt {
            counts[b as usize] += 1;
        }
        let mut cftab = [0u32; 256];
        let mut sum = 0u32;
        for i in 0..256 {
            cftab[i] = sum;
            sum += counts[i];
        }
        let mut tt = vec![0u32; n];
        for (i, &b) in bwt.iter().enumerate() {
            let pos = cftab[b as usize] as usize;
            cftab[b as usize] += 1;
            tt[pos] = i as u32;
        }

        // Walk BWT + RLE2 decoding
        let mut tpos = tt[orig_ptr] as usize;
        let mut prev_b = 0u8;
        let mut run_len = 0u8;
        let mut emitted = 0usize;
        while emitted < n {
            let b = bwt[tpos];
            tpos = tt[tpos] as usize;
            emitted += 1;

            if run_len == 4 {
                let rep = b as usize;
                let rem = max_output.saturating_sub(out.len());
                let take = rep.min(rem);
                out.resize(out.len() + take, prev_b);
                run_len = 0;
                if out.len() >= RATIO_MIN_OUTPUT_BYTES
                    && (out.len() as f64 / denom) > MAX_COMPRESSION_RATIO
                {
                    return (None, Some("archive:ratio_exceeded:bz2".to_string()));
                }
                if out.len() >= max_output {
                    return (
                        Some(out),
                        Some(format!("archive:member_size_capped:{max_output}")),
                    );
                }
            } else {
                if out.len() >= max_output {
                    return (
                        Some(out),
                        Some(format!("archive:member_size_capped:{max_output}")),
                    );
                }
                out.push(b);
                if run_len == 0 || b != prev_b {
                    prev_b = b;
                    run_len = 1;
                } else {
                    run_len += 1;
                }
                if out.len() >= RATIO_MIN_OUTPUT_BYTES
                    && (out.len() as f64 / denom) > MAX_COMPRESSION_RATIO
                {
                    return (None, Some("archive:ratio_exceeded:bz2".to_string()));
                }
            }
        }
    }

    if out.is_empty() {
        (None, None)
    } else {
        (Some(out), None)
    }
}
