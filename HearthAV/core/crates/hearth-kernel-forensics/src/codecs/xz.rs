// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust bounded XZ / LZMA2 (+ x86 BCJ filter) exact end-of-stream decoder.

use super::*;

// ---------------------------------------------------------------------------
// 3. Pure-Rust XZ / LZMA2 (+ x86 BCJ filter) Exact-End-of-Stream Decoder
// ---------------------------------------------------------------------------

pub(super) struct RangeDecoder<'a> {
    pub(super) data: &'a [u8],
    pub(super) pos: usize,
    pub(super) range: u32,
    pub(super) code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        let [0, b1, b2, b3, b4, ..] = *data else {
            return None;
        };
        Some(Self {
            data,
            pos: 5,
            range: 0xFFFF_FFFF,
            code: u32::from_be_bytes([b1, b2, b3, b4]),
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

pub(super) struct LenDecoder {
    pub(super) choice: u16,
    pub(super) choice2: u16,
    pub(super) low: [[u16; 8]; 16],
    pub(super) mid: [[u16; 8]; 16],
    pub(super) high: [u16; 256],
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

pub(super) struct Lzma1State {
    pub(super) lc: usize,
    pub(super) lp: usize,
    pub(super) pb: usize,
    pub(super) is_match: [[u16; 16]; 12],
    pub(super) is_rep: [u16; 12],
    pub(super) is_rep_g0: [u16; 12],
    pub(super) is_rep_g1: [u16; 12],
    pub(super) is_rep_g2: [u16; 12],
    pub(super) is_rep0_long: [[u16; 16]; 12],
    pub(super) pos_slot: [[u16; 64]; 4],
    pub(super) pos_decoders: [u16; 115],
    pub(super) align_decoder: [u16; 16],
    pub(super) len_dec: LenDecoder,
    pub(super) rep_len_dec: LenDecoder,
    pub(super) lit_probs: Vec<u16>,
    pub(super) state: usize,
    pub(super) rep0: usize,
    pub(super) rep1: usize,
    pub(super) rep2: usize,
    pub(super) rep3: usize,
    pub(super) initialized_props: bool,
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
                if !copy_match_overlap(out, self.rep0 + 1, copy_len) {
                    return false;
                }
            }
        }
        if has_exact_size && out.len() != target_len {
            return false;
        }
        true
    }
}

pub(super) fn read_xz_vli(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut num = 0u64;
    for i in 0..9usize {
        let &b = data.get(*pos)?;
        *pos += 1;
        num |= ((b & 0x7F) as u64) << (i * 7);
        if (b & 0x80) == 0 {
            return Some(num);
        }
    }
    None
}

/// Optional x86 BCJ inverse filter (XZ filter ID 0x04) for x86 ELF `.ko.xz` payloads.
pub(super) fn apply_x86_bcj_decode(buf: &mut [u8], start_offset: u32) {
    let n = buf.len();
    if n < 5 {
        return;
    }
    let mut prev_mask: u32 = 0;
    let mut prev_pos: usize = 0;
    let mut i: usize = 0;
    let limit = n - 4;
    while i < limit {
        let b = buf.get(i).copied().unwrap_or(0);
        if b != 0xE8 && b != 0xE9 {
            i += 1;
            continue;
        }
        let delta = i.saturating_sub(prev_pos);
        if delta > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << delta) & 7;
        }
        if prev_mask != 0 {
            let mask_byte = match prev_mask {
                1 | 2 | 4 => buf.get(i + 4 - (prev_mask.trailing_zeros() as usize)).copied().unwrap_or(0),
                _ => 0,
            };
            if mask_byte == 0x00 || mask_byte == 0xFF {
                prev_pos = i;
                prev_mask = ((prev_mask << 1) | 1) & 7;
                i += 1;
                continue;
            }
        }
        let Some(b4) = buf.get(i + 4).copied() else {
            break;
        };
        if b4 == 0x00 || b4 == 0xFF {
            let b1 = buf.get(i + 1).copied().unwrap_or(0);
            let b2 = buf.get(i + 2).copied().unwrap_or(0);
            let b3 = buf.get(i + 3).copied().unwrap_or(0);
            let src = u32::from_le_bytes([b1, b2, b3, b4]);
            let ip = start_offset.wrapping_add(i as u32).wrapping_add(5);
            let mut dest = src.wrapping_sub(ip);
            if prev_mask != 0 {
                let shift = (3u32.saturating_sub(prev_mask.trailing_zeros())) * 8;
                let high = (dest >> shift) & 0xFF;
                if high == 0x00 || high == 0xFF {
                    dest = src ^ ((1u32 << (32 - shift)) - 1);
                    dest = dest.wrapping_sub(ip);
                }
            }
            let out_bytes = dest.to_le_bytes();
            if let Some(dst) = buf.get_mut(i + 1..i + 5) {
                dst.copy_from_slice(&out_bytes);
            }
            prev_pos = i;
            prev_mask = 0;
            i += 5;
        } else {
            prev_pos = i;
            prev_mask = ((prev_mask << 1) | 1) & 7;
            i += 1;
        }
    }
}

pub(super) fn decode_lzma2_block(
    stream: &[u8],
    dict_size: usize,
    out: &mut Vec<u8>,
    stream_in_base: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
) -> Result<usize, CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "xz".to_string(),
        reason: msg.to_string(),
    };
    let mut pos = 0usize;
    let mut lzma = Lzma1State::new();
    let mut dict_start = out.len();
    let mut chunks = 0usize;

    while pos < stream.len() && chunks < 1_000_000 {
        chunks += 1;
        let Some(&ctrl) = stream.get(pos) else {
            break;
        };
        pos += 1;
        if ctrl == 0x00 {
            return Ok(pos);
        }

        if ctrl == 0x01 || ctrl == 0x02 {
            if ctrl == 0x01 {
                dict_start = out.len();
                lzma.reset_state();
            }
            let u_minus_1 = r_u16_be(stream, pos).ok_or_else(|| err("truncated lzma2 uncomp"))?;
            pos += 2;
            let u_len = (u_minus_1 as usize) + 1;
            let raw = stream
                .get(pos..pos.saturating_add(u_len))
                .ok_or_else(|| err("truncated lzma2 uncomp body"))?;
            pos += u_len;

            check_bomb_budget(
                "xz",
                stream_in_base.saturating_add(pos),
                out.len().saturating_add(raw.len()),
                total_out_so_far,
                max_total_bytes,
                max_ratio,
            )?;
            out.extend_from_slice(raw);
            continue;
        }

        if (ctrl & 0x80) == 0 {
            return Err(err("invalid lzma2 control byte"));
        }

        let reset_mode = (ctrl >> 5) & 3;
        let u_lo = r_u16_be(stream, pos).ok_or_else(|| err("truncated lzma2 hdr"))?;
        let c_lo = r_u16_be(stream, pos + 2).ok_or_else(|| err("truncated lzma2 hdr"))?;
        pos += 4;
        let uncomp_len = ((((ctrl & 0x1F) as usize) << 16) | (u_lo as usize)) + 1;
        let comp_len = (c_lo as usize) + 1;

        if reset_mode == 3 {
            dict_start = out.len();
        }
        if reset_mode >= 2 {
            let &pbyte = stream.get(pos).ok_or_else(|| err("truncated lzma2 props"))?;
            pos += 1;
            if !lzma.set_props(pbyte) {
                return Err(err("invalid lzma2 props"));
            }
        } else if reset_mode == 1 {
            if !lzma.initialized_props {
                return Err(err("missing lzma2 props"));
            }
            lzma.reset_state();
        }

        let comp_slice = stream
            .get(pos..pos.saturating_add(comp_len))
            .ok_or_else(|| err("truncated lzma2 comp chunk"))?;
        pos += comp_len;

        let expected_after = out.len().saturating_add(uncomp_len);
        check_bomb_budget(
            "xz",
            stream_in_base.saturating_add(pos),
            expected_after,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;

        if !lzma.decode_chunk(comp_slice, out, expected_after, dict_size, dict_start, true) {
            return Err(err("lzma2 chunk decode failed"));
        }
    }
    Err(err("lzma2 block missing terminator"))
}

pub(super) fn stream_decompress_xz(
    data: &[u8],
    start: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(usize, usize), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "xz".to_string(),
        reason: msg.to_string(),
    };
    if data.get(start..start.saturating_add(6)) != Some(MAGIC_XZ.as_slice()) {
        return Err(err("invalid xz magic"));
    }
    if start.saturating_add(24) > data.len() {
        return Err(err("truncated xz stream"));
    }
    let check_type = data.get(start + 7).copied().unwrap_or(0xFF) & 0x0F;
    let check_size: usize = match check_type {
        0 => 0,
        1 => 4,
        4 => 8,
        10 => 32,
        _ => return Err(err("unsupported xz check type")),
    };

    let mut pos = start + 12;
    let mut out = Vec::new();
    let mut blocks = 0usize;
    let mut saw_footer = false;

    while pos < data.len() && blocks < 4096 {
        blocks += 1;
        let Some(&hdr_size_byte) = data.get(pos) else {
            return Err(err("truncated xz block header"));
        };
        if hdr_size_byte == 0x00 {
            // Stream Index reached! Parse exact Index + Footer for seg_end.
            let index_start = pos;
            pos += 1;
            let num_records = read_xz_vli(data, &mut pos).ok_or_else(|| err("truncated xz index records"))?;
            if num_records > 100_000 {
                return Err(err("excessive xz index records"));
            }
            for _ in 0..num_records {
                let _unpadded = read_xz_vli(data, &mut pos).ok_or_else(|| err("truncated xz index entry"))?;
                let _uncomp = read_xz_vli(data, &mut pos).ok_or_else(|| err("truncated xz index entry"))?;
            }
            // Index padding (0..3 NUL bytes to 4-byte boundary from index_start)
            while !(pos.saturating_sub(index_start)).is_multiple_of(4) {
                let &pad = data.get(pos).ok_or_else(|| err("truncated xz index pad"))?;
                if pad != 0 {
                    return Err(err("non-zero xz index padding"));
                }
                pos += 1;
            }
            // 4-byte Index CRC32 + 12-byte Stream Footer
            let footer_end = pos
                .checked_add(16)
                .ok_or_else(|| err("xz footer overflow"))?;
            if footer_end > data.len() {
                return Err(err("truncated xz stream footer"));
            }
            let footer_magic = data.get(footer_end - 2..footer_end);
            if footer_magic != Some(b"YZ".as_slice()) {
                return Err(err("invalid xz footer magic"));
            }
            pos = footer_end;
            saw_footer = true;
            break;
        }

        let hdr_size = (hdr_size_byte as usize + 1) * 4;
        if hdr_size < 8 || pos.saturating_add(hdr_size) > data.len() {
            return Err(err("xz block header out of bounds"));
        }
        let &block_flags = data.get(pos + 1).ok_or_else(|| err("truncated xz block flags"))?;
        let num_filters = ((block_flags & 0x03) as usize) + 1;
        let mut hpos = pos + 2;
        let hdr_end = pos + hdr_size - 4;

        if (block_flags & 0x40) != 0 && read_xz_vli(data, &mut hpos).is_none() {
            return Err(err("truncated xz block comp_size"));
        }
        if (block_flags & 0x80) != 0 {
            let u_sz = read_xz_vli(data, &mut hpos).ok_or_else(|| err("truncated xz block uncomp_size"))?;
            let rem = data.len().saturating_sub(start);
            check_bomb_budget(
                "xz",
                rem,
                u_sz.min(usize::MAX as u64) as usize,
                total_out_so_far.saturating_add(out.len()),
                max_total_bytes,
                max_ratio,
            )?;
        }

        let mut lzma2_dict_size: Option<usize> = None;
        let mut x86_bcj_start: Option<u32> = None;
        for _ in 0..num_filters {
            if hpos >= hdr_end {
                return Err(err("truncated xz filter chain"));
            }
            let fid = read_xz_vli(data, &mut hpos).ok_or_else(|| err("truncated xz filter id"))?;
            let plen = read_xz_vli(data, &mut hpos).ok_or_else(|| err("truncated xz filter plen"))? as usize;
            if hpos.saturating_add(plen) > hdr_end {
                return Err(err("xz filter props out of bounds"));
            }
            if fid == 0x21 && plen == 1 {
                if let Some(&prop) = data.get(hpos) {
                    let bits = prop & 0x3F;
                    let ds = if bits >= 40 {
                        64 * 1024 * 1024
                    } else {
                        ((2usize | ((bits & 1) as usize)) << ((bits / 2) + 11))
                            .clamp(4096, 64 * 1024 * 1024)
                    };
                    lzma2_dict_size = Some(ds);
                }
            } else if fid == 0x04 {
                let off = if plen == 4 {
                    r_u32_le(data, hpos).unwrap_or(0)
                } else {
                    0
                };
                x86_bcj_start = Some(off);
            }
            hpos += plen;
        }

        let dict_size = lzma2_dict_size.ok_or_else(|| err("xz block missing LZMA2 filter"))?;
        let body_start = pos + hdr_size;
        let block_body = data.get(body_start..).ok_or_else(|| err("truncated xz block body"))?;
        let block_out_start = out.len();

        let consumed = decode_lzma2_block(
            block_body,
            dict_size,
            &mut out,
            body_start.saturating_sub(start),
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;

        if let Some(bcj_off) = x86_bcj_start {
            if let Some(blk_slice) = out.get_mut(block_out_start..) {
                apply_x86_bcj_decode(blk_slice, bcj_off);
            }
        }

        if let Some(produced) = out.get(block_out_start..) {
            for chunk in produced.chunks(DECOMP_CHUNK_SIZE) {
                on_chunk(chunk);
            }
        }

        let padded = (consumed.saturating_add(3)) & !3;
        let next = body_start
            .checked_add(padded)
            .and_then(|p| p.checked_add(check_size))
            .ok_or_else(|| err("xz block next offset overflow"))?;
        if next <= pos || next > data.len() {
            return Err(err("xz block end out of bounds"));
        }
        pos = next;
    }

    if !saw_footer {
        return Err(err("missing xz stream footer"));
    }
    Ok((pos, out.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xz_requires_yz_footer_and_exact_chunk_len() {
        let mut no_footer = MAGIC_XZ.to_vec();
        no_footer.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // flags (check=0) + CRC
        no_footer.extend_from_slice(&[0x02, 0x00, 0x21, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // 12B LZMA2 block hdr
        no_footer.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // empty LZMA2 block + pad, no index/footer
        assert!(matches!(
            stream_decompress_xz(&no_footer, 0, 0, 1024, 100.0, &mut |_| {}),
            Err(CodecError::Corrupt { ref reason, .. }) if reason.contains("footer")
        ));
        let mut st = Lzma1State::new();
        assert!(st.set_props(0x5D));
        st.is_match[0][0] = 2048;
        st.is_rep[0] = 0;
        st.pos_slot[0] = [2048; 64];
        st.align_decoder = [2048; 16];
        let mut out = Vec::new();
        assert!(!st.decode_chunk(&[0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], &mut out, 8, 4096, 0, true));
    }
}
