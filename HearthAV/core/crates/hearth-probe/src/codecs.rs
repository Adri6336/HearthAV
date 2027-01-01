//! Pure-Rust, zero-unsafe, strictly bounded decompression codecs for Stage 0 & Stage 1:
//!   - LZMA1 (ZIP Method 14 & raw `.lzma`)
//!   - XZ / LZMA2 (`.xz` container streams)
//!   - BZip2 (`BZh1..9` streams)
//!   - Zstandard (`0x28 0xB5 0x2F 0xFD` RFC 8878 frames: Raw, RLE, FSE+Huffman Compressed)
//!
//! All decoders enforce strict memory caps, step caps, and 100:1 compression-ratio
//! bomb guards, with zero `unsafe`, zero `.unwrap()`/`.expect()`, and zero panics
//! on adversarial/fuzzed inputs.

use crate::stage0::{MAX_COMPRESSION_RATIO, RATIO_MIN_OUTPUT_BYTES};

#[inline]
fn r_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[inline]
fn r_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

#[inline]
fn r_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[inline]
fn r_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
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
        let [0, b1, b2, b3, b4, ..] = *data else {
            return None;
        };
        let code = u32::from_be_bytes([b1, b2, b3, b4]);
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
            let Some(p) = probs.get_mut(m) else {
                return 0;
            };
            let bit = self.decode_bit(p) as usize;
            m = (m << 1) | bit;
        }
        m.wrapping_sub(1usize << num_bits) as u32
    }

    fn decode_bit_tree_rev(&mut self, probs: &mut [u16], num_bits: usize) -> u32 {
        let mut m = 1usize;
        let mut sym = 0u32;
        for i in 0..num_bits {
            let Some(p) = probs.get_mut(m) else {
                return sym;
            };
            let bit = self.decode_bit(p);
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
            let Some(probs) = self.low.get_mut(pos_state & 15) else {
                return 0;
            };
            rc.decode_bit_tree(probs, 3) as usize
        } else if rc.decode_bit(&mut self.choice2) == 0 {
            let Some(probs) = self.mid.get_mut(pos_state & 15) else {
                return 8;
            };
            8 + rc.decode_bit_tree(probs, 3) as usize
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

            let Some(is_match_prob) = self
                .is_match
                .get_mut(self.state)
                .and_then(|row| row.get_mut(pos_state))
            else {
                return false;
            };
            if rc.decode_bit(is_match_prob) == 0 {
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
                let Some(is_rep_prob) = self.is_rep.get_mut(self.state) else {
                    return false;
                };
                if rc.decode_bit(is_rep_prob) == 1 {
                    let Some(is_rep_g0_prob) = self.is_rep_g0.get_mut(self.state) else {
                        return false;
                    };
                    if rc.decode_bit(is_rep_g0_prob) == 0 {
                        let Some(is_rep0_long_prob) = self
                            .is_rep0_long
                            .get_mut(self.state)
                            .and_then(|row| row.get_mut(pos_state))
                        else {
                            return false;
                        };
                        if rc.decode_bit(is_rep0_long_prob) == 0 {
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
                        let Some(is_rep_g1_prob) = self.is_rep_g1.get_mut(self.state) else {
                            return false;
                        };
                        let dist = if rc.decode_bit(is_rep_g1_prob) == 0 {
                            self.rep1
                        } else {
                            let Some(is_rep_g2_prob) = self.is_rep_g2.get_mut(self.state) else {
                                return false;
                            };
                            let d = if rc.decode_bit(is_rep_g2_prob) == 0 {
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
                    let Some(pos_slot_row) = self.pos_slot.get_mut(len_to_pos) else {
                        return false;
                    };
                    let ps = rc.decode_bit_tree(pos_slot_row, 6) as usize;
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
    let Some(&props_byte) = comp_data.get(4) else {
        return (None, None);
    };
    if !lzma.set_props(props_byte) {
        return (None, None);
    }
    let dict_size = r_u32_le(comp_data, 5).unwrap_or(4096).clamp(4096, 8 * 1024 * 1024) as usize;
    let Some(stream) = comp_data.get(9..) else {
        return (None, None);
    };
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
    let Some(&props_byte) = comp_data.first() else {
        return (None, None);
    };
    if !lzma.set_props(props_byte) {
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
    let Some(stream) = comp_data.get(13..) else {
        return (None, None);
    };
    if !lzma.decode_chunk(stream, &mut out, target_len, dict_size, 0, has_exact) || out.is_empty() {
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
        let Some(&ctrl) = stream.get(pos) else {
            break;
        };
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
            if let Some(chunk) = raw.get(..take) {
                out.extend_from_slice(chunk);
            }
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

/// Skip one XZ Stream Index + Footer (`YZ`) + optional 4-byte padding; returns next stream offset.
fn skip_xz_index_and_footer(data: &[u8], idx_start: usize) -> Option<usize> {
    if data.get(idx_start) != Some(&0x00) {
        return None;
    }
    let mut p = idx_start.saturating_add(1);
    let rec_cnt = read_xz_vli(data, &mut p)?;
    if rec_cnt > 1_000_000 {
        return None;
    }
    for _ in 0..rec_cnt {
        let _unpadded = read_xz_vli(data, &mut p)?;
        let _uncomp = read_xz_vli(data, &mut p)?;
    }
    while (p.saturating_sub(idx_start) & 3) != 0 {
        if data.get(p) != Some(&0x00) {
            return None;
        }
        p = p.saturating_add(1);
    }
    p = p.saturating_add(4); // Index CRC32
    let footer_end = p.checked_add(12)?;
    if footer_end > data.len() || data.get(p + 10..footer_end) != Some(b"YZ") {
        return None;
    }
    let mut next = footer_end;
    while data.get(next..next.saturating_add(4)) == Some(&[0, 0, 0, 0]) {
        next = next.saturating_add(4);
    }
    Some(next)
}

/// Bounded pure-Rust XZ (`.xz`) container decompressor (supports LZMA2 blocks & multi-stream XZ).
pub fn decode_xz_bounded(
    data: &[u8],
    max_output: usize,
) -> (Option<Vec<u8>>, Option<String>) {
    if data.len() < 24 || max_output == 0 || !data.starts_with(b"\xfd7zXZ\x00") {
        return (None, None);
    }
    let mut stream_off = 0usize;
    let mut streams = 0usize;
    let mut out = Vec::new();
    let mut blocks = 0usize;

    while stream_off < data.len() && streams < 8 && out.len() < max_output {
        if data.get(stream_off..stream_off.saturating_add(6)) != Some(b"\xfd7zXZ\x00") {
            break;
        }
        streams += 1;
        let check_type = data.get(stream_off.saturating_add(7)).copied().unwrap_or(0xFF) & 0x0F;
        let check_size: usize = match check_type {
            0 => 0,
            1 => 4,  // CRC32
            4 => 8,  // CRC64
            10 => 32, // SHA-256
            _ => return (None, Some("archive:unsupported_filter:xz".to_string())),
        };
        let mut pos = stream_off.saturating_add(12);
        let mut stream_done = false;
        while pos < data.len() && blocks < 64 && out.len() < max_output {
            blocks += 1;
            let Some(&hdr_size_byte) = data.get(pos) else { break; };
            if hdr_size_byte == 0x00 {
                stream_done = true;
                break; // Stream Index reached
            }
            let hdr_size = (hdr_size_byte as usize + 1) * 4;
            if hdr_size < 8 || pos.saturating_add(hdr_size) > data.len() { break; }
            let Some(&block_flags) = data.get(pos + 1) else { break; };
            let num_filters = ((block_flags & 0x03) as usize) + 1;
            if num_filters != 1 {
                return (None, Some("archive:unsupported_filter:xz".to_string()));
            }
            let mut hpos = pos + 2;
            let hdr_end = pos + hdr_size - 4; // exclude 4-byte header CRC32
            if (block_flags & 0x40) != 0 && read_xz_vli(data, &mut hpos).is_none() { break; }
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
            let (Some(fid), Some(plen)) = (read_xz_vli(data, &mut hpos), read_xz_vli(data, &mut hpos)) else {
                break;
            };
            let plen = plen as usize;
            if fid != 0x21 || plen != 1 || hpos.saturating_add(plen) > hdr_end {
                return (None, Some("archive:unsupported_filter:xz".to_string()));
            }
            let Some(&prop) = data.get(hpos) else { break; };
            let bits = prop & 0x3F;
            let dict_size = if bits >= 40 {
                8 * 1024 * 1024
            } else {
                ((2usize | ((bits & 1) as usize)) << ((bits / 2) + 11)).clamp(4096, 8 * 1024 * 1024)
            };
            let body_start = pos + hdr_size;
            let Some(block_body) = data.get(body_start..) else { break; };
            if block_body.is_empty() { break; }
            match decode_lzma2_block(block_body, dict_size, &mut out, max_output, data.len()) {
                Ok(consumed) => {
                    if out.len() >= max_output {
                        return (Some(out), Some(format!("archive:member_size_capped:{max_output}")));
                    }
                    let padded = (consumed.saturating_add(3)) & !3;
                    let next = body_start.saturating_add(padded).saturating_add(check_size);
                    if next <= pos || next > data.len() { break; }
                    pos = next;
                }
                Err(e) if e.starts_with("archive:") => return (None, Some(e)),
                Err(_) => break,
            }
        }
        if !stream_done || data.len().saturating_sub(pos) < 20 {
            return ((!out.is_empty()).then_some(out), Some("archive:incomplete:xz".into()));
        }
        let Some(next_stream) = skip_xz_index_and_footer(data, pos) else {
            return ((!out.is_empty()).then_some(out), Some("archive:incomplete:xz".into()));
        };
        if next_stream >= data.len() {
            return (Some(out), None);
        }
        stream_off = next_stream;
    }
    if stream_off < data.len() && data.get(stream_off..stream_off.saturating_add(6)) == Some(b"\xfd7zXZ\x00") {
        return ((!out.is_empty()).then_some(out), Some("archive:incomplete:xz".into()));
    }
    (Some(out), None)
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
        while self.bit_cnt < need {
            let Some(&b) = self.data.get(self.byte_pos) else {
                break;
            };
            self.bit_buf = (self.bit_buf << 8) | (b as u64);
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
                    if let Some(slot) = perm.get_mut(pp) {
                        *slot = sym as u16;
                        pp += 1;
                    }
                }
            }
        }
        let mut base = [0i32; 22];
        let mut limit = [0i32; 22];
        for &l in lengths {
            if let Some(slot) = base.get_mut((l as usize) + 1) {
                *slot += 1;
            }
        }
        let mut acc = 0i32;
        for slot in &mut base {
            acc += *slot;
            *slot = acc;
        }
        let mut vec = 0i32;
        for i in min_len..=max_len {
            let b_next = base.get(i + 1).copied().unwrap_or(0);
            let b_cur = base.get(i).copied().unwrap_or(0);
            vec += b_next - b_cur;
            if let Some(slot) = limit.get_mut(i) {
                *slot = vec - 1;
            }
            vec <<= 1;
        }
        for i in (min_len + 1)..=max_len {
            let prev_lim = limit.get(i - 1).copied().unwrap_or(0);
            if let Some(slot) = base.get_mut(i) {
                *slot = ((prev_lim + 1) << 1) - *slot;
            }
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
        while zvec > *self.limit.get(zn)? {
            zn += 1;
            if zn > self.max_len {
                return None;
            }
            let b = br.read_bit()? as i32;
            zvec = (zvec << 1) | b;
        }
        let idx = zvec - *self.base.get(zn)?;
        if idx < 0 {
            return None;
        }
        self.perm.get(idx as usize).map(|&v| v as usize)
    }
}

/// Bounded pure-Rust BZip2 (`BZh1..9`) decompressor.
pub fn decode_bz2_bounded(
    data: &[u8],
    max_output: usize,
) -> (Option<Vec<u8>>, Option<String>) {
    if data.len() < 14 || max_output == 0 || !data.starts_with(b"BZh") {
        return (None, None);
    }
    let Some(&lvl) = data.get(3) else {
        return (None, None);
    };
    if !(b'1'..=b'9').contains(&lvl) {
        return (None, None);
    }
    let block_cap = ((lvl - b'0') as usize) * 100_000;
    let max_bwt_len = block_cap.min(max_output.saturating_add(4096)).min(900_000);
    let denom = data.len().max(1) as f64;

    let Some(body) = data.get(4..) else {
        return (None, None);
    };
    let mut br = BitReader::new(body);
    let mut out = Vec::new();
    let mut blocks = 0usize;

    while blocks < 16 && out.len() < max_output {
        blocks += 1;
        let Some(hi) = br.read_bits(24) else { break };
        let Some(lo) = br.read_bits(24) else { break };
        let magic = ((hi as u64) << 24) | (lo as u64);
        if magic == 0x1772_4538_5090 {
            // Consume the trailer without claiming CRC verification. A
            // second member is outside this decoder's coverage.
            if br.read_bits(32).is_some() && br.byte_pos == body.len() {
                return (Some(out), None);
            }
            break;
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
            let Some(prefix) = sel_mtf.get_mut(..=j) else {
                return (None, None);
            };
            prefix.rotate_right(1);
            let Some(&tmp) = prefix.first() else {
                return (None, None);
            };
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
        let Some(&first_sel) = selectors.first() else {
            return (None, None);
        };
        let mut cur_tbl_idx = first_sel as usize;

        let mut next_sym = |br: &mut BitReader<'_>| -> Option<usize> {
            if group_pos == 0 {
                cur_tbl_idx = *selectors.get(group_idx)? as usize;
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
                let Some(&ch) = mtf.first() else {
                    return (None, None);
                };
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
                let Some(prefix) = mtf.get_mut(..=idx) else {
                    return (None, None);
                };
                prefix.rotate_right(1);
                let Some(&ch) = prefix.first() else {
                    return (None, None);
                };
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
            if let Some(c) = counts.get_mut(b as usize) {
                *c += 1;
            }
        }
        let mut cftab = [0u32; 256];
        let mut sum = 0u32;
        for (cf, &cnt) in cftab.iter_mut().zip(counts.iter()) {
            *cf = sum;
            sum += cnt;
        }
        let mut tt = vec![0u32; n];
        for (i, &b) in bwt.iter().enumerate() {
            let Some(cf) = cftab.get_mut(b as usize) else {
                return (None, None);
            };
            let pos = *cf as usize;
            *cf += 1;
            let Some(slot) = tt.get_mut(pos) else {
                return (None, None);
            };
            *slot = i as u32;
        }

        // Walk BWT + RLE2 decoding
        let Some(&init_tpos) = tt.get(orig_ptr) else {
            return (None, None);
        };
        let mut tpos = init_tpos as usize;
        let mut prev_b = 0u8;
        let mut run_len = 0u8;
        let mut emitted = 0usize;
        while emitted < n {
            let Some(&b) = bwt.get(tpos) else {
                return (None, None);
            };
            let Some(&next_tpos) = tt.get(tpos) else {
                return (None, None);
            };
            tpos = next_tpos as usize;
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

    ((!out.is_empty()).then_some(out), Some("archive:incomplete:bz2".into()))
}

// ---------------------------------------------------------------------------
// Bounded Pure-Rust Zstandard (RFC 8878) Frame Decoder (Zero-Unsafe, Fuzz-Safe)
// Supports Raw, RLE, and FSE+Huffman Compressed blocks + skippable frames.
// ---------------------------------------------------------------------------

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIP_MAGIC_LO: u32 = 0x184D_2A50;
const ZSTD_SKIP_MAGIC_HI: u32 = 0x184D_2A5F;
const ZSTD_MAX_BLOCK_SIZE: usize = 128 * 1024;

const ZSTD_LL_DEFAULT_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1,
    1, -1, -1, -1, -1,
];

const ZSTD_OF_DEFAULT_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

const ZSTD_ML_DEFAULT_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

const ZSTD_LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];

const ZSTD_LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];

const ZSTD_ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];

const ZSTD_ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

#[derive(Clone, Copy, Default)]
struct FseEntry {
    symbol: u8,
    num_bits: u8,
    baseline: u16,
}

#[derive(Clone)]
struct FseTable {
    acc_log: u8,
    entries: Vec<FseEntry>,
}

impl FseTable {
    fn from_rle(sym: u8) -> Self {
        Self {
            acc_log: 0,
            entries: vec![FseEntry {
                symbol: sym,
                num_bits: 0,
                baseline: 0,
            }],
        }
    }

    fn build(acc_log: u8, norm: &[i16]) -> Option<Self> {
        if acc_log > 9 || norm.is_empty() || norm.len() > 256 {
            return None;
        }
        let sz = 1usize << (acc_log as usize);
        let mask = sz - 1;
        let step = (sz >> 1) + (sz >> 3) + 3;

        let mut table_sym = vec![0u8; sz];
        let mut sym_next = vec![0u16; norm.len()];
        let mut high_thresh = sz;

        for (s, &p) in norm.iter().enumerate() {
            if p == -1 {
                high_thresh = high_thresh.checked_sub(1)?;
                if let Some(slot) = table_sym.get_mut(high_thresh) {
                    *slot = s as u8;
                }
                if let Some(sn) = sym_next.get_mut(s) {
                    *sn = 1;
                }
            }
        }

        let mut pos = 0usize;
        for (s, &p) in norm.iter().enumerate() {
            if p > 0 {
                if let Some(sn) = sym_next.get_mut(s) {
                    *sn = p as u16;
                }
                for _ in 0..(p as usize) {
                    if let Some(slot) = table_sym.get_mut(pos) {
                        *slot = s as u8;
                    }
                    let mut guard = 0usize;
                    loop {
                        pos = (pos + step) & mask;
                        guard += 1;
                        if pos < high_thresh || guard > sz {
                            break;
                        }
                    }
                    if guard > sz {
                        return None;
                    }
                }
            }
        }
        if pos != 0 {
            return None;
        }

        let mut entries = Vec::with_capacity(sz);
        for &sym in &table_sym {
            let s_idx = sym as usize;
            let next_st = *sym_next.get(s_idx)?;
            if next_st == 0 {
                return None;
            }
            if let Some(sn) = sym_next.get_mut(s_idx) {
                *sn = next_st.wrapping_add(1);
            }
            let high_bit = 15u32.saturating_sub(next_st.leading_zeros());
            if high_bit > acc_log as u32 {
                return None;
            }
            let nb_bits = (acc_log as u32) - high_bit;
            let baseline = ((next_st as usize) << nb_bits).checked_sub(sz)?;
            entries.push(FseEntry {
                symbol: sym,
                num_bits: nb_bits as u8,
                baseline: baseline as u16,
            });
        }
        Some(Self { acc_log, entries })
    }

    fn read_from_stream(data: &[u8], max_sym: usize, max_log: u8) -> Option<(Self, usize)> {
        if data.is_empty() {
            return None;
        }
        let mut bit_pos: usize = 0;
        let total_bits = data.len().saturating_mul(8);

        let peek_bits = |bp: usize, n: usize| -> u32 {
            if n == 0 {
                return 0;
            }
            let byte_idx = bp >> 3;
            let bit_off = bp & 7;
            let mut raw = 0u64;
            for k in 0..4usize {
                if let Some(&b) = data.get(byte_idx + k) {
                    raw |= (b as u64) << (k * 8);
                }
            }
            let mask = if n >= 32 { u32::MAX as u64 } else { (1u64 << n) - 1 };
            ((raw >> bit_off) & mask) as u32
        };

        if total_bits < 4 {
            return None;
        }
        let acc_log = (peek_bits(bit_pos, 4) as u8) + 5;
        bit_pos += 4;
        if acc_log > max_log {
            return None;
        }

        let mut remaining: i32 = (1i32 << (acc_log as u32)) + 1;
        let mut threshold: i32 = 1i32 << (acc_log as u32);
        let mut nb_bits: usize = (acc_log as usize) + 1;
        let mut norm = vec![0i16; max_sym + 1];
        let mut sym: usize = 0;
        let mut prev_zero = false;

        while remaining > 1 && sym <= max_sym {
            if prev_zero {
                loop {
                    if bit_pos + 2 > total_bits {
                        return None;
                    }
                    let rep = peek_bits(bit_pos, 2) as usize;
                    bit_pos += 2;
                    sym = sym.saturating_add(rep);
                    if sym > max_sym {
                        return None;
                    }
                    if rep < 3 {
                        break;
                    }
                }
                prev_zero = false;
            }

            if bit_pos + nb_bits.saturating_sub(1) > total_bits {
                return None;
            }
            let max_v = 2 * threshold - 1 - remaining;
            let low = peek_bits(bit_pos, nb_bits - 1) as i32;
            let count = if low < max_v {
                bit_pos += nb_bits - 1;
                low
            } else {
                if bit_pos + nb_bits > total_bits {
                    return None;
                }
                let mut full = peek_bits(bit_pos, nb_bits) as i32;
                bit_pos += nb_bits;
                if full >= threshold {
                    full -= max_v;
                }
                full
            };

            let prob = count - 1;
            if let Some(slot) = norm.get_mut(sym) {
                *slot = prob as i16;
            }
            sym += 1;

            if prob == 0 {
                prev_zero = true;
            } else if prob == -1 {
                remaining -= 1;
            } else {
                remaining -= prob;
            }
            if remaining < 1 {
                return None;
            }
            while remaining < threshold && nb_bits > 1 {
                nb_bits -= 1;
                threshold >>= 1;
            }
        }

        if remaining != 1 {
            return None;
        }
        let consumed = bit_pos.div_ceil(8);
        if consumed > data.len() {
            return None;
        }
        let tbl = Self::build(acc_log, norm.get(..sym)?)?;
        Some((tbl, consumed))
    }
}

/// RFC 8878 reverse bitstream reader (sentinel `1` bit in last byte, reads MSB-first backwards).
struct ZstdRevBits<'a> {
    data: &'a [u8],
    /// Total unread bits remaining, indexed from LSB of byte 0 up to sentinel.
    bits_left: usize,
}

impl<'a> ZstdRevBits<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        let &last = data.last()?;
        if last == 0 {
            return None;
        }
        let top_bit = 7 - (last.leading_zeros() as usize);
        let bits_left = (data.len() - 1) * 8 + top_bit;
        Some(Self { data, bits_left })
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.bits_left
    }

    #[inline]
    fn read_bits(&mut self, n: usize) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        if n > 32 || n > self.bits_left {
            return None;
        }
        let start_bit = self.bits_left - n;
        self.bits_left = start_bit;
        let byte_idx = start_bit >> 3;
        let bit_off = start_bit & 7;
        let mut raw = 0u64;
        for k in 0..5usize {
            if let Some(&b) = self.data.get(byte_idx + k) {
                raw |= (b as u64) << (k * 8);
            }
        }
        let mask = if n == 32 { u32::MAX as u64 } else { (1u64 << n) - 1 };
        Some(((raw >> bit_off) & mask) as u32)
    }

    /// Peek `n` bits (<= 16), zero-padding on the right if fewer than `n` bits remain.
    #[inline]
    fn peek_padded(&self, n: usize) -> usize {
        if n == 0 || self.bits_left == 0 {
            return 0;
        }
        let avail = n.min(self.bits_left);
        let start_bit = self.bits_left - avail;
        let byte_idx = start_bit >> 3;
        let bit_off = start_bit & 7;
        let mut raw = 0u64;
        for k in 0..4usize {
            if let Some(&b) = self.data.get(byte_idx + k) {
                raw |= (b as u64) << (k * 8);
            }
        }
        let mask = (1u64 << avail) - 1;
        let val = ((raw >> bit_off) & mask) as usize;
        val << (n - avail)
    }

    #[inline]
    fn consume(&mut self, n: usize) -> bool {
        if n > self.bits_left {
            return false;
        }
        self.bits_left -= n;
        true
    }
}

#[derive(Clone)]
struct ZstdHuffTable {
    max_bits: usize,
    /// Flat lookup table of size `1 << max_bits`: `(symbol, num_bits)`.
    table: Vec<(u8, u8)>,
}

impl ZstdHuffTable {
    fn from_weights(raw_weights: &[u8]) -> Option<Self> {
        if raw_weights.is_empty() || raw_weights.len() > 255 {
            return None;
        }
        let mut weight_sum: u32 = 0;
        for &w in raw_weights {
            if w > 11 {
                return None;
            }
            if w > 0 {
                weight_sum = weight_sum.checked_add(1u32 << (w - 1))?;
            }
        }
        if weight_sum == 0 {
            return None;
        }
        let max_bits = (32 - weight_sum.leading_zeros()) as usize;
        if max_bits == 0 || max_bits > 11 {
            return None;
        }
        let total_space = 1u32 << max_bits;
        let leftover = total_space.checked_sub(weight_sum)?;
        if leftover == 0 || !leftover.is_power_of_two() {
            return None;
        }
        let last_weight = (leftover.trailing_zeros() as u8) + 1;

        let mut weights = Vec::with_capacity(raw_weights.len() + 1);
        weights.extend_from_slice(raw_weights);
        weights.push(last_weight);

        let mut rank_count = [0usize; 13];
        for &w in &weights {
            if let Some(rc) = rank_count.get_mut(w as usize) {
                *rc += 1;
            }
        }

        let mut rank_idx = [0usize; 13];
        let mut cur = 0usize;
        for w in 1..=max_bits {
            if let Some(ri) = rank_idx.get_mut(w) {
                *ri = cur;
            }
            let cnt = rank_count.get(w).copied().unwrap_or(0);
            cur = cur.saturating_add(cnt << (w - 1));
        }
        if cur != (1usize << max_bits) {
            return None;
        }

        let mut table = vec![(0u8, 0u8); 1usize << max_bits];
        for (sym, &w) in weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let wu = w as usize;
            let nbits = (max_bits + 1).checked_sub(wu)? as u8;
            let span = 1usize << (wu - 1);
            let start = rank_idx.get(wu).copied()?;
            let end = start.checked_add(span)?;
            if let Some(slice) = table.get_mut(start..end) {
                for slot in slice {
                    *slot = (sym as u8, nbits);
                }
            } else {
                return None;
            }
            if let Some(ri) = rank_idx.get_mut(wu) {
                *ri = end;
            }
        }

        Some(Self { max_bits, table })
    }

    fn parse(data: &[u8]) -> Option<(Self, usize)> {
        let &hdr = data.first()?;
        if hdr >= 128 {
            let num_w = (hdr - 127) as usize;
            let nbytes = num_w.div_ceil(2);
            let body = data.get(1..1 + nbytes)?;
            let mut weights = Vec::with_capacity(num_w);
            for &b in body {
                weights.push(b >> 4);
                if weights.len() < num_w {
                    weights.push(b & 0x0F);
                }
            }
            let tbl = Self::from_weights(&weights)?;
            Some((tbl, 1 + nbytes))
        } else {
            let comp_sz = hdr as usize;
            let stream = data.get(1..1 + comp_sz)?;
            let (fse, hdr_sz) = FseTable::read_from_stream(stream, 12, 6)?;
            let bit_slice = stream.get(hdr_sz..)?;
            let mut rbr = ZstdRevBits::new(bit_slice)?;
            let mut st1 = rbr.read_bits(fse.acc_log as usize)? as usize;
            let mut st2 = rbr.read_bits(fse.acc_log as usize)? as usize;
            let mut weights = Vec::with_capacity(256);

            loop {
                if weights.len() >= 255 {
                    return None;
                }
                let e1 = *fse.entries.get(st1)?;
                weights.push(e1.symbol);
                if rbr.remaining() < e1.num_bits as usize {
                    let e2 = *fse.entries.get(st2)?;
                    weights.push(e2.symbol);
                    break;
                }
                let b1 = rbr.read_bits(e1.num_bits as usize)? as usize;
                st1 = (e1.baseline as usize) + b1;

                if weights.len() >= 255 {
                    return None;
                }
                let e2 = *fse.entries.get(st2)?;
                weights.push(e2.symbol);
                if rbr.remaining() < e2.num_bits as usize {
                    let e1_fin = *fse.entries.get(st1)?;
                    weights.push(e1_fin.symbol);
                    break;
                }
                let b2 = rbr.read_bits(e2.num_bits as usize)? as usize;
                st2 = (e2.baseline as usize) + b2;
            }
            let tbl = Self::from_weights(&weights)?;
            Some((tbl, 1 + comp_sz))
        }
    }

    fn decode_stream(&self, stream: &[u8], out: &mut Vec<u8>, max_emit: usize) -> bool {
        let Some(mut rbr) = ZstdRevBits::new(stream) else {
            return false;
        };
        let mut produced = 0usize;
        while rbr.remaining() > 0 && produced < max_emit {
            let idx = rbr.peek_padded(self.max_bits);
            let Some(&(sym, nbits)) = self.table.get(idx) else {
                return false;
            };
            if nbits == 0 || !rbr.consume(nbits as usize) {
                return false;
            }
            out.push(sym);
            produced += 1;
        }
        rbr.remaining() == 0
    }
}

struct ZstdFrameState {
    huff: Option<ZstdHuffTable>,
    ll_tbl: Option<FseTable>,
    of_tbl: Option<FseTable>,
    ml_tbl: Option<FseTable>,
    rep: [usize; 3],
}

impl ZstdFrameState {
    fn new() -> Self {
        Self {
            huff: None,
            ll_tbl: None,
            of_tbl: None,
            ml_tbl: None,
            rep: [1, 4, 8],
        }
    }
}

struct ZstdSeqTableSpec<'a> {
    default_dist: &'a [i16],
    default_log: u8,
    max_sym: usize,
    max_log: u8,
}

fn zstd_select_seq_table(
    mode: u8,
    prev: &Option<FseTable>,
    spec: &ZstdSeqTableSpec<'_>,
    stream: &[u8],
    pos: &mut usize,
) -> Option<FseTable> {
    match mode {
        0 => FseTable::build(spec.default_log, spec.default_dist),
        1 => {
            let &sym = stream.get(*pos)?;
            *pos += 1;
            if (sym as usize) > spec.max_sym {
                return None;
            }
            Some(FseTable::from_rle(sym))
        }
        2 => {
            let slice = stream.get(*pos..)?;
            let (tbl, consumed) = FseTable::read_from_stream(slice, spec.max_sym, spec.max_log)?;
            *pos += consumed;
            Some(tbl)
        }
        3 => prev.clone(),
        _ => None,
    }
}

fn zstd_decode_compressed_block(
    block: &[u8],
    state: &mut ZstdFrameState,
    out: &mut Vec<u8>,
    max_output: usize,
    denom: f64,
) -> Result<(), String> {
    if block.is_empty() {
        return Err("empty_block".to_string());
    }
    let &b0 = block.first().ok_or_else(|| "empty_block".to_string())?;
    let lit_type = b0 & 3;
    let size_fmt = (b0 >> 2) & 3;
    let mut pos: usize;
    let mut literals: Vec<u8> = Vec::new();

    match lit_type {
        0 | 1 => {
            // Raw or RLE literals
            let regen_size: usize = match size_fmt {
                0 | 2 => {
                    pos = 1;
                    (b0 >> 3) as usize
                }
                1 => {
                    let b1 = *block.get(1).ok_or_else(|| "trunc_lit".to_string())?;
                    pos = 2;
                    ((u16::from_le_bytes([b0, b1]) >> 4) & 0x0FFF) as usize
                }
                3 => {
                    let b1 = *block.get(1).ok_or_else(|| "trunc_lit".to_string())?;
                    let b2 = *block.get(2).ok_or_else(|| "trunc_lit".to_string())?;
                    pos = 3;
                    (((b0 as usize) | ((b1 as usize) << 8) | ((b2 as usize) << 16)) >> 4) & 0xFFFFF
                }
                _ => return Err("bad_lit_fmt".to_string()),
            };
            if regen_size > ZSTD_MAX_BLOCK_SIZE {
                return Err("lit_too_large".to_string());
            }
            if lit_type == 0 {
                let slice = block
                    .get(pos..pos.saturating_add(regen_size))
                    .ok_or_else(|| "trunc_raw_lit".to_string())?;
                literals.extend_from_slice(slice);
                pos += regen_size;
            } else {
                let &fill = block.get(pos).ok_or_else(|| "trunc_rle_lit".to_string())?;
                pos += 1;
                literals.resize(regen_size, fill);
            }
        }
        2 | 3 => {
            // Compressed (2) or Treeless (3) Huffman literals
            let (num_streams, regen_size, comp_size) = match size_fmt {
                0 | 1 => {
                    let b1 = *block.get(1).ok_or_else(|| "trunc_huff_hdr".to_string())? as u32;
                    let b2 = *block.get(2).ok_or_else(|| "trunc_huff_hdr".to_string())? as u32;
                    pos = 3;
                    let v = ((b0 as u32) | (b1 << 8) | (b2 << 16)) >> 4;
                    let rs = (v & 0x3FF) as usize;
                    let cs = ((v >> 10) & 0x3FF) as usize;
                    (if size_fmt == 0 { 1usize } else { 4usize }, rs, cs)
                }
                2 => {
                    let raw = r_u32_le(block, 0).ok_or_else(|| "trunc_huff_hdr".to_string())?;
                    pos = 4;
                    let v = raw >> 4;
                    let rs = (v & 0x3FFF) as usize;
                    let cs = ((v >> 14) & 0x3FFF) as usize;
                    (4usize, rs, cs)
                }
                3 => {
                    let raw = r_u32_le(block, 0).ok_or_else(|| "trunc_huff_hdr".to_string())? as u64;
                    let b4 = *block.get(4).ok_or_else(|| "trunc_huff_hdr".to_string())? as u64;
                    pos = 5;
                    let v = (raw | (b4 << 32)) >> 4;
                    let rs = (v & 0x3FFFF) as usize;
                    let cs = ((v >> 18) & 0x3FFFF) as usize;
                    (4usize, rs, cs)
                }
                _ => return Err("bad_huff_fmt".to_string()),
            };
            if regen_size > ZSTD_MAX_BLOCK_SIZE {
                return Err("lit_too_large".to_string());
            }
            let comp_end = pos.checked_add(comp_size).ok_or_else(|| "lit_ovf".to_string())?;
            let comp_slice = block
                .get(pos..comp_end)
                .ok_or_else(|| "trunc_comp_lit".to_string())?;
            pos = comp_end;

            let data_start = if lit_type == 2 {
                let (tbl, used) =
                    ZstdHuffTable::parse(comp_slice).ok_or_else(|| "bad_huff_tbl".to_string())?;
                state.huff = Some(tbl);
                used
            } else {
                0
            };
            let huff = state
                .huff
                .as_ref()
                .ok_or_else(|| "missing_huff_tbl".to_string())?;
            let streams_buf = comp_slice
                .get(data_start..)
                .ok_or_else(|| "trunc_huff_streams".to_string())?;

            literals.reserve(regen_size);
            if num_streams == 1 {
                if !huff.decode_stream(streams_buf, &mut literals, regen_size)
                    || literals.len() != regen_size
                {
                    return Err("huff_1s_fail".to_string());
                }
            } else {
                let s1 = r_u16_le(streams_buf, 0).ok_or_else(|| "trunc_jt".to_string())? as usize;
                let s2 = r_u16_le(streams_buf, 2).ok_or_else(|| "trunc_jt".to_string())? as usize;
                let s3 = r_u16_le(streams_buf, 4).ok_or_else(|| "trunc_jt".to_string())? as usize;
                let o1 = 6usize;
                let o2 = o1.checked_add(s1).ok_or_else(|| "jt_ovf".to_string())?;
                let o3 = o2.checked_add(s2).ok_or_else(|| "jt_ovf".to_string())?;
                let o4 = o3.checked_add(s3).ok_or_else(|| "jt_ovf".to_string())?;
                if o4 > streams_buf.len() {
                    return Err("jt_oob".to_string());
                }
                let q = regen_size.div_ceil(4);
                let s4_max = regen_size.saturating_sub(q.saturating_mul(3));
                let parts = [
                    (streams_buf.get(o1..o2), q),
                    (streams_buf.get(o2..o3), q),
                    (streams_buf.get(o3..o4), q),
                    (streams_buf.get(o4..), s4_max),
                ];
                for (sl_opt, lim) in parts {
                    let sl = sl_opt.ok_or_else(|| "jt_slice".to_string())?;
                    if !huff.decode_stream(sl, &mut literals, lim) {
                        return Err("huff_4s_fail".to_string());
                    }
                }
                if literals.len() != regen_size {
                    return Err("huff_4s_len".to_string());
                }
            }
        }
        _ => return Err("bad_lit_type".to_string()),
    }

    // Sequences Section
    let &s0 = block.get(pos).ok_or_else(|| "trunc_seq_cnt".to_string())?;
    pos += 1;
    let num_seq: usize = if s0 == 0 {
        0
    } else if s0 < 128 {
        s0 as usize
    } else if s0 < 255 {
        let &s1 = block.get(pos).ok_or_else(|| "trunc_seq_cnt".to_string())?;
        pos += 1;
        (((s0 as usize) - 128) << 8) + (s1 as usize)
    } else {
        let lo = r_u16_le(block, pos).ok_or_else(|| "trunc_seq_cnt".to_string())? as usize;
        pos += 2;
        lo + 0x7F00
    };

    if num_seq == 0 {
        let expected = out.len().saturating_add(literals.len());
        if expected >= RATIO_MIN_OUTPUT_BYTES && (expected as f64 / denom) > MAX_COMPRESSION_RATIO {
            return Err("archive:ratio_exceeded:zstd".to_string());
        }
        let rem = max_output.saturating_sub(out.len());
        let take = literals.len().min(rem);
        if let Some(sl) = literals.get(..take) {
            out.extend_from_slice(sl);
        }
        return Ok(());
    }

    let &modes = block.get(pos).ok_or_else(|| "trunc_modes".to_string())?;
    pos += 1;
    if (modes & 3) != 0 {
        return Err("bad_mode_reserved".to_string());
    }
    let ll_mode = (modes >> 6) & 3;
    let of_mode = (modes >> 4) & 3;
    let ml_mode = (modes >> 2) & 3;

    let ll_tbl = zstd_select_seq_table(
        ll_mode,
        &state.ll_tbl,
        &ZstdSeqTableSpec {
            default_dist: &ZSTD_LL_DEFAULT_DIST,
            default_log: 6,
            max_sym: 35,
            max_log: 9,
        },
        block,
        &mut pos,
    )
    .ok_or_else(|| "bad_ll_tbl".to_string())?;
    let of_tbl = zstd_select_seq_table(
        of_mode,
        &state.of_tbl,
        &ZstdSeqTableSpec {
            default_dist: &ZSTD_OF_DEFAULT_DIST,
            default_log: 5,
            max_sym: 31,
            max_log: 8,
        },
        block,
        &mut pos,
    )
    .ok_or_else(|| "bad_of_tbl".to_string())?;
    let ml_tbl = zstd_select_seq_table(
        ml_mode,
        &state.ml_tbl,
        &ZstdSeqTableSpec {
            default_dist: &ZSTD_ML_DEFAULT_DIST,
            default_log: 6,
            max_sym: 52,
            max_log: 9,
        },
        block,
        &mut pos,
    )
    .ok_or_else(|| "bad_ml_tbl".to_string())?;

    state.ll_tbl = Some(ll_tbl);
    state.of_tbl = Some(of_tbl);
    state.ml_tbl = Some(ml_tbl);

    let ll_ref = state.ll_tbl.as_ref().ok_or_else(|| "no_ll".to_string())?;
    let of_ref = state.of_tbl.as_ref().ok_or_else(|| "no_of".to_string())?;
    let ml_ref = state.ml_tbl.as_ref().ok_or_else(|| "no_ml".to_string())?;

    let seq_bits = block.get(pos..).ok_or_else(|| "trunc_seq_bits".to_string())?;
    let mut rbr = ZstdRevBits::new(seq_bits).ok_or_else(|| "bad_seq_rbr".to_string())?;

    let mut ll_st = rbr
        .read_bits(ll_ref.acc_log as usize)
        .ok_or_else(|| "init_ll".to_string())? as usize;
    let mut of_st = rbr
        .read_bits(of_ref.acc_log as usize)
        .ok_or_else(|| "init_of".to_string())? as usize;
    let mut ml_st = rbr
        .read_bits(ml_ref.acc_log as usize)
        .ok_or_else(|| "init_ml".to_string())? as usize;

    let mut lit_pos = 0usize;

    for i in 0..num_seq {
        let ll_e = *ll_ref.entries.get(ll_st).ok_or_else(|| "ll_st_oob".to_string())?;
        let of_e = *of_ref.entries.get(of_st).ok_or_else(|| "of_st_oob".to_string())?;
        let ml_e = *ml_ref.entries.get(ml_st).ok_or_else(|| "ml_st_oob".to_string())?;

        let of_code = of_e.symbol as usize;
        if of_code > 31 {
            return Err("of_code_oob".to_string());
        }
        let of_extra = rbr
            .read_bits(of_code)
            .ok_or_else(|| "of_extra".to_string())? as usize;
        let of_val = (1usize << of_code).saturating_add(of_extra);

        let ml_code = ml_e.symbol as usize;
        let ml_base = *ZSTD_ML_BASE
            .get(ml_code)
            .ok_or_else(|| "ml_code_oob".to_string())? as usize;
        let ml_nb = *ZSTD_ML_BITS
            .get(ml_code)
            .ok_or_else(|| "ml_bits_oob".to_string())? as usize;
        let ml_extra = rbr.read_bits(ml_nb).ok_or_else(|| "ml_extra".to_string())? as usize;
        let ml = ml_base.saturating_add(ml_extra);

        let ll_code = ll_e.symbol as usize;
        let ll_base = *ZSTD_LL_BASE
            .get(ll_code)
            .ok_or_else(|| "ll_code_oob".to_string())? as usize;
        let ll_nb = *ZSTD_LL_BITS
            .get(ll_code)
            .ok_or_else(|| "ll_bits_oob".to_string())? as usize;
        let ll_extra = rbr.read_bits(ll_nb).ok_or_else(|| "ll_extra".to_string())? as usize;
        let ll = ll_base.saturating_add(ll_extra);

        if i + 1 < num_seq {
            let ll_b = rbr
                .read_bits(ll_e.num_bits as usize)
                .ok_or_else(|| "ll_upd".to_string())? as usize;
            let ml_b = rbr
                .read_bits(ml_e.num_bits as usize)
                .ok_or_else(|| "ml_upd".to_string())? as usize;
            let of_b = rbr
                .read_bits(of_e.num_bits as usize)
                .ok_or_else(|| "of_upd".to_string())? as usize;
            ll_st = (ll_e.baseline as usize) + ll_b;
            ml_st = (ml_e.baseline as usize) + ml_b;
            of_st = (of_e.baseline as usize) + of_b;
        }

        // Resolve Repeat_Offsets (RFC 8878 §3.1.1.5)
        let offset = if of_val > 3 {
            let off = of_val - 3;
            state.rep[2] = state.rep[1];
            state.rep[1] = state.rep[0];
            state.rep[0] = off;
            off
        } else {
            let rep_idx = if ll == 0 { of_val } else { of_val - 1 };
            match rep_idx {
                0 => state.rep[0],
                1 => {
                    state.rep.swap(0, 1);
                    state.rep[0]
                }
                2 => {
                    let off = state.rep[2];
                    state.rep[2] = state.rep[1];
                    state.rep[1] = state.rep[0];
                    state.rep[0] = off;
                    off
                }
                3 => {
                    let off = state
                        .rep[0]
                        .checked_sub(1)
                        .filter(|&v| v > 0)
                        .ok_or_else(|| "rep0_zero".to_string())?;
                    state.rep[2] = state.rep[1];
                    state.rep[1] = state.rep[0];
                    state.rep[0] = off;
                    off
                }
                _ => return Err("rep_idx_oob".to_string()),
            }
        };

        // Emit literals
        let lit_end = lit_pos
            .checked_add(ll)
            .ok_or_else(|| "lit_pos_ovf".to_string())?;
        let lit_slice = literals
            .get(lit_pos..lit_end)
            .ok_or_else(|| "lit_oob".to_string())?;
        lit_pos = lit_end;

        let after_seq = out.len().saturating_add(ll).saturating_add(ml);
        if after_seq >= RATIO_MIN_OUTPUT_BYTES && (after_seq as f64 / denom) > MAX_COMPRESSION_RATIO {
            return Err("archive:ratio_exceeded:zstd".to_string());
        }

        let rem_lit = max_output.saturating_sub(out.len());
        let take_lit = lit_slice.len().min(rem_lit);
        if let Some(sl) = lit_slice.get(..take_lit) {
            out.extend_from_slice(sl);
        }
        if out.len() >= max_output {
            return Ok(());
        }

        // Emit match copy (overlap-safe)
        if offset == 0 || offset > out.len() {
            return Err("match_off_oob".to_string());
        }
        let copy_ml = ml.min(max_output.saturating_sub(out.len()));
        for _ in 0..copy_ml {
            let src_idx = out.len() - offset;
            let &b = out.get(src_idx).ok_or_else(|| "match_src_oob".to_string())?;
            out.push(b);
        }
        if out.len() >= max_output {
            return Ok(());
        }
    }

    // Trailing literals
    if lit_pos < literals.len() {
        let tail = literals.get(lit_pos..).unwrap_or(&[]);
        let expected = out.len().saturating_add(tail.len());
        if expected >= RATIO_MIN_OUTPUT_BYTES && (expected as f64 / denom) > MAX_COMPRESSION_RATIO {
            return Err("archive:ratio_exceeded:zstd".to_string());
        }
        let rem = max_output.saturating_sub(out.len());
        let take = tail.len().min(rem);
        if let Some(sl) = tail.get(..take) {
            out.extend_from_slice(sl);
        }
    }
    Ok(())
}

/// Bounded pure-Rust Zstandard (`0x28 0xB5 0x2F 0xFD`, RFC 8878) frame decompressor.
pub fn decode_zstd_bounded(
    data: &[u8],
    max_output: usize,
) -> (Option<Vec<u8>>, Option<String>) {
    if data.len() < 9 || max_output == 0 {
        return (None, None);
    }
    let denom = data.len().max(1) as f64;
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut frames = 0usize;

    while pos + 4 <= data.len() && frames < 16 && out.len() < max_output {
        let Some(magic) = r_u32_le(data, pos) else {
            break;
        };
        if (ZSTD_SKIP_MAGIC_LO..=ZSTD_SKIP_MAGIC_HI).contains(&magic) {
            let Some(skip_sz) = r_u32_le(data, pos + 4).map(|v| v as usize) else {
                break;
            };
            let Some(next) = pos.checked_add(8).and_then(|p| p.checked_add(skip_sz)) else {
                break;
            };
            if next > data.len() {
                break;
            }
            pos = next;
            frames += 1;
            continue;
        }
        if magic != ZSTD_MAGIC {
            break;
        }
        pos += 4;
        frames += 1;

        let Some(&fhd) = data.get(pos) else {
            return (None, None);
        };
        pos += 1;

        let fcs_flag = (fhd >> 6) & 3;
        let single_seg = ((fhd >> 5) & 1) != 0;
        let reserved = (fhd >> 3) & 1;
        let has_checksum = ((fhd >> 2) & 1) != 0;
        let dict_id_flag = fhd & 3;

        if reserved != 0 {
            return (None, None);
        }
        if !single_seg {
            // Window_Descriptor (1 byte)
            if data.get(pos).is_none() {
                return (None, None);
            }
            pos += 1;
        }

        let dict_id_len: usize = match dict_id_flag {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            _ => 0,
        };
        if dict_id_len > 0 {
            let Some(did_slice) = data.get(pos..pos.saturating_add(dict_id_len)) else {
                return (None, None);
            };
            pos += dict_id_len;
            if did_slice.iter().any(|&b| b != 0) {
                // Requires external dictionary
                return (None, None);
            }
        }

        let fcs_opt: Option<u64> = match (fcs_flag, single_seg) {
            (0, false) => None,
            (0, true) => {
                let b = *data.get(pos).unwrap_or(&0) as u64;
                if pos >= data.len() {
                    return (None, None);
                }
                pos += 1;
                Some(b)
            }
            (1, _) => {
                let Some(v) = r_u16_le(data, pos) else {
                    return (None, None);
                };
                pos += 2;
                Some((v as u64) + 256)
            }
            (2, _) => {
                let Some(v) = r_u32_le(data, pos) else {
                    return (None, None);
                };
                pos += 4;
                Some(v as u64)
            }
            (3, _) => {
                let Some(v) = r_u64_le(data, pos) else {
                    return (None, None);
                };
                pos += 8;
                Some(v)
            }
            _ => None,
        };

        if let Some(fcs) = fcs_opt {
            if fcs >= RATIO_MIN_OUTPUT_BYTES as u64 && (fcs as f64 / denom) > MAX_COMPRESSION_RATIO {
                return (None, Some("archive:ratio_exceeded:zstd".to_string()));
            }
        }

        let mut fstate = ZstdFrameState::new();
        let mut blocks = 0usize;
        let frame_start = out.len();
        let mut finished = false;

        while blocks < 4096 {
            blocks += 1;
            let (Some(&h0), Some(&h1), Some(&h2)) =
                (data.get(pos), data.get(pos + 1), data.get(pos + 2))
            else {
                return (None, None);
            };
            pos += 3;
            let bhdr = (h0 as u32) | ((h1 as u32) << 8) | ((h2 as u32) << 16);
            let last_block = (bhdr & 1) != 0;
            let block_type = (bhdr >> 1) & 3;
            let block_size = (bhdr >> 3) as usize;

            if block_size > ZSTD_MAX_BLOCK_SIZE {
                return (None, None);
            }

            match block_type {
                0 => {
                    // Raw_Block
                    let Some(raw) = data.get(pos..pos.saturating_add(block_size)) else {
                        return (None, None);
                    };
                    pos += block_size;
                    let expected = out.len().saturating_add(raw.len());
                    if expected >= RATIO_MIN_OUTPUT_BYTES
                        && (expected as f64 / denom) > MAX_COMPRESSION_RATIO
                    {
                        return (None, Some("archive:ratio_exceeded:zstd".to_string()));
                    }
                    let rem = max_output.saturating_sub(out.len());
                    let take = raw.len().min(rem);
                    if let Some(sl) = raw.get(..take) {
                        out.extend_from_slice(sl);
                    }
                    if raw.len() > rem {
                        return (
                            Some(out),
                            Some(format!("archive:member_size_capped:{max_output}")),
                        );
                    }
                }
                1 => {
                    // RLE_Block (1 byte repeated block_size times)
                    let Some(&fill) = data.get(pos) else {
                        return (None, None);
                    };
                    pos += 1;
                    let expected = out.len().saturating_add(block_size);
                    if expected >= RATIO_MIN_OUTPUT_BYTES
                        && (expected as f64 / denom) > MAX_COMPRESSION_RATIO
                    {
                        return (None, Some("archive:ratio_exceeded:zstd".to_string()));
                    }
                    let rem = max_output.saturating_sub(out.len());
                    let take = block_size.min(rem);
                    out.resize(out.len() + take, fill);
                    if block_size > rem {
                        return (
                            Some(out),
                            Some(format!("archive:member_size_capped:{max_output}")),
                        );
                    }
                }
                2 => {
                    // Compressed_Block
                    let Some(cblock) = data.get(pos..pos.saturating_add(block_size)) else {
                        return (None, None);
                    };
                    pos += block_size;
                    match zstd_decode_compressed_block(cblock, &mut fstate, &mut out, max_output, denom) {
                        Ok(()) => {
                            if out.len() >= max_output && !last_block {
                                return (
                                    Some(out),
                                    Some(format!("archive:member_size_capped:{max_output}")),
                                );
                            }
                        }
                        Err(e) if e.starts_with("archive:") => {
                            return (None, Some(e));
                        }
                        Err(_) => {
                            return (None, None);
                        }
                    }
                }
                _ => {
                    // Reserved block type 3
                    return (None, None);
                }
            }

            if last_block {
                finished = true;
                break;
            }
        }

        if !finished || fcs_opt.is_some_and(|n| n != (out.len() - frame_start) as u64) {
            return ((!out.is_empty()).then_some(out), Some("archive:incomplete:zstd".into()));
        }
        if has_checksum {
            if pos + 4 > data.len() {
                return ((!out.is_empty()).then_some(out), Some("archive:incomplete:zstd".into()));
            }
            pos += 4;
        }
    }

    if frames > 0 && pos == data.len() {
        (Some(out), None)
    } else {
        ((!out.is_empty()).then_some(out), Some("archive:incomplete:zstd".into()))
    }
}
