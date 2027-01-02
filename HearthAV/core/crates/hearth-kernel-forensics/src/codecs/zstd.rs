// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust bounded Zstandard (RFC 8878) single-frame boundary scanner & decoder.

use super::*;

// ---------------------------------------------------------------------------
// 4. Pure-Rust Zstandard (RFC 8878) Single-Frame Boundary + Decoder
// ---------------------------------------------------------------------------

pub(super) const ZSTD_MAGIC: u32 = 0xFD2F_B528;
pub(super) const ZSTD_MAX_BLOCK_SIZE: usize = 128 * 1024;

pub(super) const ZSTD_LL_DEFAULT_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1,
    1, -1, -1, -1, -1,
];
pub(super) const ZSTD_OF_DEFAULT_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
pub(super) const ZSTD_ML_DEFAULT_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
pub(super) const ZSTD_LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
pub(super) const ZSTD_LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
pub(super) const ZSTD_ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
pub(super) const ZSTD_ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

/// Pre-scan a single RFC 8878 Zstandard frame (or skippable frame) to find exact end offset,
/// declared content size, and total RLE expansion before allocating decompression buffers.
pub fn parse_zstd_frame_boundary(
    data: &[u8],
    start: usize,
) -> Result<(usize, Option<u64>, usize), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "zstd".to_string(),
        reason: msg.to_string(),
    };
    let magic = r_u32_le(data, start).ok_or_else(|| err("truncated zstd magic"))?;
    if (magic & 0xFFFF_FFF0) == 0x184D_2A50 {
        let skip_sz = r_u32_le(data, start + 4).ok_or_else(|| err("truncated zstd skippable"))? as usize;
        let end = start
            .checked_add(8)
            .and_then(|p| p.checked_add(skip_sz))
            .ok_or_else(|| err("zstd skippable overflow"))?;
        if end > data.len() {
            return Err(err("zstd skippable exceeds buffer"));
        }
        return Ok((end, Some(0), 0));
    }
    if magic != ZSTD_MAGIC {
        return Err(err("unexpected zstd magic"));
    }
    let &fhd = data.get(start + 4).ok_or_else(|| err("truncated zstd FHD"))?;
    let fcs_flag = (fhd >> 6) & 3;
    let single_seg = ((fhd >> 5) & 1) != 0;
    let reserved = (fhd >> 3) & 1;
    let has_checksum = ((fhd >> 2) & 1) != 0;
    let dict_id_flag = fhd & 3;
    if reserved != 0 {
        return Err(err("zstd reserved header bit set"));
    }
    let mut pos = start + 5;
    if !single_seg {
        pos += 1;
    }
    let dict_id_len: usize = match dict_id_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        _ => 0,
    };
    pos = pos.saturating_add(dict_id_len);
    let fcs_size: usize = match (fcs_flag, single_seg) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        (3, _) => 8,
        _ => 0,
    };
    if pos.saturating_add(fcs_size) > data.len() {
        return Err(err("truncated zstd frame header"));
    }
    let declared_fcs: Option<u64> = match fcs_size {
        0 => None,
        1 => data.get(pos).map(|&b| b as u64),
        2 => r_u16_le(data, pos).map(|v| (v as u64) + 256),
        4 => r_u32_le(data, pos).map(|v| v as u64),
        8 => r_u64_le(data, pos),
        _ => None,
    };
    pos += fcs_size;

    let mut rle_expanded = 0usize;
    let mut blocks = 0usize;
    loop {
        blocks += 1;
        if blocks > 1_000_000 {
            return Err(err("zstd block count limit exceeded"));
        }
        let (Some(&h0), Some(&h1), Some(&h2)) =
            (data.get(pos), data.get(pos + 1), data.get(pos + 2))
        else {
            return Err(err("truncated zstd block header"));
        };
        pos += 3;
        let bh = (h0 as u32) | ((h1 as u32) << 8) | ((h2 as u32) << 16);
        let last_block = (bh & 1) != 0;
        let block_type = (bh >> 1) & 3;
        let block_size = (bh >> 3) as usize;
        if block_size > ZSTD_MAX_BLOCK_SIZE {
            return Err(err("zstd block exceeds maximum block size"));
        }
        let payload_len = match block_type {
            0 | 2 => block_size,
            1 => {
                rle_expanded = rle_expanded.saturating_add(block_size);
                1
            }
            _ => return Err(err("reserved zstd block type 3")),
        };
        pos = pos
            .checked_add(payload_len)
            .ok_or_else(|| err("zstd block overflow"))?;
        if pos > data.len() {
            return Err(err("zstd block payload exceeds buffer"));
        }
        if last_block {
            break;
        }
    }

    if has_checksum {
        pos = pos
            .checked_add(4)
            .ok_or_else(|| err("zstd checksum overflow"))?;
        if pos > data.len() {
            return Err(err("truncated zstd content checksum"));
        }
    }
    Ok((pos, declared_fcs, rle_expanded))
}

#[derive(Clone, Copy, Default)]
pub(super) struct FseEntry {
    pub(super) symbol: u8,
    pub(super) num_bits: u8,
    pub(super) baseline: u16,
}

#[derive(Clone)]
pub(super) struct FseTable {
    pub(super) acc_log: u8,
    pub(super) entries: Vec<FseEntry>,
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
            let mask = if n >= 32 {
                u32::MAX as u64
            } else {
                (1u64 << n) - 1
            };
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

pub(super) struct ZstdRevBits<'a> {
    pub(super) data: &'a [u8],
    pub(super) bits_left: usize,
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
        let mask = if n == 32 {
            u32::MAX as u64
        } else {
            (1u64 << n) - 1
        };
        Some(((raw >> bit_off) & mask) as u32)
    }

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
pub(super) struct ZstdHuffTable {
    pub(super) max_bits: usize,
    pub(super) table: Vec<(u8, u8)>,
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

pub(super) struct ZstdFrameState {
    pub(super) huff: Option<ZstdHuffTable>,
    pub(super) ll_tbl: Option<FseTable>,
    pub(super) of_tbl: Option<FseTable>,
    pub(super) ml_tbl: Option<FseTable>,
    pub(super) rep0: usize,
    pub(super) rep1: usize,
    pub(super) rep2: usize,
}

impl ZstdFrameState {
    fn new() -> Self {
        Self {
            huff: None,
            ll_tbl: None,
            of_tbl: None,
            ml_tbl: None,
            rep0: 1,
            rep1: 4,
            rep2: 8,
        }
    }
}

pub(super) struct ZstdSeqTableSpec<'a> {
    pub(super) default_dist: &'a [i16],
    pub(super) default_log: u8,
    pub(super) max_sym: usize,
    pub(super) max_log: u8,
}

pub(super) fn zstd_select_seq_table(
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

#[allow(clippy::too_many_arguments)]
pub(super) fn zstd_decode_compressed_block(
    block: &[u8],
    state: &mut ZstdFrameState,
    out: &mut Vec<u8>,
    frame_comp_len: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
) -> Result<(), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "zstd".to_string(),
        reason: msg.to_string(),
    };
    let &b0 = block.first().ok_or_else(|| err("empty zstd block"))?;
    let lit_type = b0 & 3;
    let size_fmt = (b0 >> 2) & 3;
    let mut pos: usize;
    let mut literals: Vec<u8> = Vec::new();

    match lit_type {
        0 | 1 => {
            let regen_size: usize = match size_fmt {
                0 | 2 => {
                    pos = 1;
                    (b0 >> 3) as usize
                }
                1 => {
                    let b1 = *block.get(1).ok_or_else(|| err("trunc_lit"))?;
                    pos = 2;
                    ((u16::from_le_bytes([b0, b1]) >> 4) & 0x0FFF) as usize
                }
                3 => {
                    let b1 = *block.get(1).ok_or_else(|| err("trunc_lit"))?;
                    let b2 = *block.get(2).ok_or_else(|| err("trunc_lit"))?;
                    pos = 3;
                    (((b0 as usize) | ((b1 as usize) << 8) | ((b2 as usize) << 16)) >> 4) & 0xFFFFF
                }
                _ => return Err(err("bad_lit_fmt")),
            };
            if regen_size > ZSTD_MAX_BLOCK_SIZE {
                return Err(err("lit_too_large"));
            }
            if lit_type == 0 {
                let slice = block
                    .get(pos..pos.saturating_add(regen_size))
                    .ok_or_else(|| err("trunc_raw_lit"))?;
                literals.extend_from_slice(slice);
                pos += regen_size;
            } else {
                let &fill = block.get(pos).ok_or_else(|| err("trunc_rle_lit"))?;
                pos += 1;
                literals.resize(regen_size, fill);
            }
        }
        2 | 3 => {
            let (num_streams, regen_size, comp_size) = match size_fmt {
                0 | 1 => {
                    let b1 = *block.get(1).ok_or_else(|| err("trunc_huff_hdr"))? as u32;
                    let b2 = *block.get(2).ok_or_else(|| err("trunc_huff_hdr"))? as u32;
                    pos = 3;
                    let v = ((b0 as u32) | (b1 << 8) | (b2 << 16)) >> 4;
                    let rs = (v & 0x3FF) as usize;
                    let cs = ((v >> 10) & 0x3FF) as usize;
                    (if size_fmt == 0 { 1usize } else { 4usize }, rs, cs)
                }
                2 => {
                    let raw = r_u32_le(block, 0).ok_or_else(|| err("trunc_huff_hdr"))?;
                    pos = 4;
                    let v = raw >> 4;
                    let rs = (v & 0x3FFF) as usize;
                    let cs = ((v >> 14) & 0x3FFF) as usize;
                    (4usize, rs, cs)
                }
                3 => {
                    let raw = r_u32_le(block, 0).ok_or_else(|| err("trunc_huff_hdr"))? as u64;
                    let b4 = *block.get(4).ok_or_else(|| err("trunc_huff_hdr"))? as u64;
                    pos = 5;
                    let v = (raw | (b4 << 32)) >> 4;
                    let rs = (v & 0x3FFFF) as usize;
                    let cs = ((v >> 18) & 0x3FFFF) as usize;
                    (4usize, rs, cs)
                }
                _ => return Err(err("bad_huff_fmt")),
            };
            if regen_size > ZSTD_MAX_BLOCK_SIZE {
                return Err(err("lit_too_large"));
            }
            let comp_end = pos.checked_add(comp_size).ok_or_else(|| err("lit_ovf"))?;
            let comp_slice = block
                .get(pos..comp_end)
                .ok_or_else(|| err("trunc_comp_lit"))?;
            pos = comp_end;

            let data_start = if lit_type == 2 {
                let (tbl, used) = ZstdHuffTable::parse(comp_slice).ok_or_else(|| err("bad_huff_tbl"))?;
                state.huff = Some(tbl);
                used
            } else {
                0
            };
            let huff = state.huff.as_ref().ok_or_else(|| err("missing_huff_tbl"))?;
            let streams_buf = comp_slice
                .get(data_start..)
                .ok_or_else(|| err("trunc_huff_streams"))?;

            literals.reserve(regen_size);
            if num_streams == 1 {
                if !huff.decode_stream(streams_buf, &mut literals, regen_size)
                    || literals.len() != regen_size
                {
                    return Err(err("huff_1s_fail"));
                }
            } else {
                let s1 = r_u16_le(streams_buf, 0).ok_or_else(|| err("trunc_jt"))? as usize;
                let s2 = r_u16_le(streams_buf, 2).ok_or_else(|| err("trunc_jt"))? as usize;
                let s3 = r_u16_le(streams_buf, 4).ok_or_else(|| err("trunc_jt"))? as usize;
                let o1 = 6usize;
                let o2 = o1.checked_add(s1).ok_or_else(|| err("jt_ovf"))?;
                let o3 = o2.checked_add(s2).ok_or_else(|| err("jt_ovf"))?;
                let o4 = o3.checked_add(s3).ok_or_else(|| err("jt_ovf"))?;
                if o4 > streams_buf.len() {
                    return Err(err("jt_oob"));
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
                    let sl = sl_opt.ok_or_else(|| err("jt_slice"))?;
                    if !huff.decode_stream(sl, &mut literals, lim) {
                        return Err(err("huff_4s_fail"));
                    }
                }
                if literals.len() != regen_size {
                    return Err(err("huff_4s_len"));
                }
            }
        }
        _ => return Err(err("bad_lit_type")),
    }

    let &s0 = block.get(pos).ok_or_else(|| err("trunc_seq_cnt"))?;
    pos += 1;
    let num_seq: usize = if s0 == 0 {
        0
    } else if s0 < 128 {
        s0 as usize
    } else if s0 < 255 {
        let &s1 = block.get(pos).ok_or_else(|| err("trunc_seq_cnt"))?;
        pos += 1;
        (((s0 as usize) - 128) << 8) + (s1 as usize)
    } else {
        let lo = r_u16_le(block, pos).ok_or_else(|| err("trunc_seq_cnt"))? as usize;
        pos += 2;
        lo + 0x7F00
    };

    if num_seq == 0 {
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            out.len().saturating_add(literals.len()),
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
        out.extend_from_slice(&literals);
        return Ok(());
    }

    let &modes = block.get(pos).ok_or_else(|| err("trunc_modes"))?;
    pos += 1;
    if (modes & 3) != 0 {
        return Err(err("bad_mode_reserved"));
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
    .ok_or_else(|| err("bad_ll_tbl"))?;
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
    .ok_or_else(|| err("bad_of_tbl"))?;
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
    .ok_or_else(|| err("bad_ml_tbl"))?;

    state.ll_tbl = Some(ll_tbl);
    state.of_tbl = Some(of_tbl);
    state.ml_tbl = Some(ml_tbl);

    let ll_ref = state.ll_tbl.as_ref().ok_or_else(|| err("no_ll"))?;
    let of_ref = state.of_tbl.as_ref().ok_or_else(|| err("no_of"))?;
    let ml_ref = state.ml_tbl.as_ref().ok_or_else(|| err("no_ml"))?;

    let seq_bits = block.get(pos..).ok_or_else(|| err("trunc_seq_bits"))?;
    let mut rbr = ZstdRevBits::new(seq_bits).ok_or_else(|| err("bad_seq_rbr"))?;

    let mut ll_st = rbr.read_bits(ll_ref.acc_log as usize).ok_or_else(|| err("init_ll"))? as usize;
    let mut of_st = rbr.read_bits(of_ref.acc_log as usize).ok_or_else(|| err("init_of"))? as usize;
    let mut ml_st = rbr.read_bits(ml_ref.acc_log as usize).ok_or_else(|| err("init_ml"))? as usize;

    let mut lit_pos = 0usize;

    for i in 0..num_seq {
        let ll_e = *ll_ref.entries.get(ll_st).ok_or_else(|| err("ll_st_oob"))?;
        let of_e = *of_ref.entries.get(of_st).ok_or_else(|| err("of_st_oob"))?;
        let ml_e = *ml_ref.entries.get(ml_st).ok_or_else(|| err("ml_st_oob"))?;

        let of_code = of_e.symbol as usize;
        if of_code > 31 {
            return Err(err("of_code_oob"));
        }
        let of_extra = rbr.read_bits(of_code).ok_or_else(|| err("of_extra"))? as usize;
        let of_val = (1usize << of_code).saturating_add(of_extra);

        let ml_code = ml_e.symbol as usize;
        let ml_base = *ZSTD_ML_BASE.get(ml_code).ok_or_else(|| err("ml_code_oob"))? as usize;
        let ml_nb = *ZSTD_ML_BITS.get(ml_code).ok_or_else(|| err("ml_bits_oob"))? as usize;
        let ml_extra = rbr.read_bits(ml_nb).ok_or_else(|| err("ml_extra"))? as usize;
        let ml = ml_base.saturating_add(ml_extra);

        let ll_code = ll_e.symbol as usize;
        let ll_base = *ZSTD_LL_BASE.get(ll_code).ok_or_else(|| err("ll_code_oob"))? as usize;
        let ll_nb = *ZSTD_LL_BITS.get(ll_code).ok_or_else(|| err("ll_bits_oob"))? as usize;
        let ll_extra = rbr.read_bits(ll_nb).ok_or_else(|| err("ll_extra"))? as usize;
        let ll = ll_base.saturating_add(ll_extra);

        if i + 1 < num_seq {
            let ll_b = rbr.read_bits(ll_e.num_bits as usize).ok_or_else(|| err("ll_upd"))? as usize;
            let ml_b = rbr.read_bits(ml_e.num_bits as usize).ok_or_else(|| err("ml_upd"))? as usize;
            let of_b = rbr.read_bits(of_e.num_bits as usize).ok_or_else(|| err("of_upd"))? as usize;
            ll_st = (ll_e.baseline as usize) + ll_b;
            ml_st = (ml_e.baseline as usize) + ml_b;
            of_st = (of_e.baseline as usize) + of_b;
        }

        let offset = if of_val > 3 {
            let off = of_val - 3;
            state.rep2 = state.rep1;
            state.rep1 = state.rep0;
            state.rep0 = off;
            off
        } else {
            let rep_idx = if ll == 0 { of_val } else { of_val - 1 };
            match rep_idx {
                0 => state.rep0,
                1 => {
                    std::mem::swap(&mut state.rep0, &mut state.rep1);
                    state.rep0
                }
                2 => {
                    let off = state.rep2;
                    state.rep2 = state.rep1;
                    state.rep1 = state.rep0;
                    state.rep0 = off;
                    off
                }
                3 => {
                    let off = state
                        .rep0
                        .checked_sub(1)
                        .filter(|&v| v > 0)
                        .ok_or_else(|| err("rep0_zero"))?;
                    state.rep2 = state.rep1;
                    state.rep1 = state.rep0;
                    state.rep0 = off;
                    off
                }
                _ => return Err(err("rep_idx_oob")),
            }
        };

        let lit_end = lit_pos.checked_add(ll).ok_or_else(|| err("lit_pos_ovf"))?;
        let lit_slice = literals.get(lit_pos..lit_end).ok_or_else(|| err("lit_oob"))?;
        lit_pos = lit_end;

        let after_seq = out.len().saturating_add(ll).saturating_add(ml);
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            after_seq,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
        out.extend_from_slice(lit_slice);

        if !copy_match_overlap(out, offset, ml) {
            return Err(err("match_off_oob"));
        }
    }

    if lit_pos < literals.len() {
        let tail = literals.get(lit_pos..).unwrap_or(&[]);
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            out.len().saturating_add(tail.len()),
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
        out.extend_from_slice(tail);
    }
    Ok(())
}

pub(super) fn stream_decompress_zstd(
    data: &[u8],
    start: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(usize, usize), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "zstd".to_string(),
        reason: msg.to_string(),
    };
    let (frame_end, declared_fcs, rle_expanded) = parse_zstd_frame_boundary(data, start)?;
    let frame_comp_len = frame_end.saturating_sub(start);

    // Instant pre-decode bomb check on declared FCS & RLE blocks (< 1 ms)
    if let Some(fcs) = declared_fcs {
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            fcs.min(usize::MAX as u64) as usize,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
    }
    if rle_expanded > 0 {
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            rle_expanded,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
    }

    let magic = r_u32_le(data, start).ok_or_else(|| err("truncated zstd magic"))?;
    if (magic & 0xFFFF_FFF0) == 0x184D_2A50 {
        return Ok((frame_end, 0));
    }

    let &fhd = data.get(start + 4).ok_or_else(|| err("truncated zstd FHD"))?;
    let fcs_flag = (fhd >> 6) & 3;
    let single_seg = ((fhd >> 5) & 1) != 0;
    let dict_id_flag = fhd & 3;
    let mut pos = start + 5;
    if !single_seg {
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
        let did = data.get(pos..pos + dict_id_len).ok_or_else(|| err("trunc dict id"))?;
        if did.iter().any(|&b| b != 0) {
            return Err(err("external zstd dictionary required"));
        }
        pos += dict_id_len;
    }
    let fcs_size: usize = match (fcs_flag, single_seg) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        (3, _) => 8,
        _ => 0,
    };
    pos += fcs_size;

    let init_cap = declared_fcs
        .map(|f| (f as usize).min(4 * 1024 * 1024))
        .unwrap_or(65_536);
    let mut out = Vec::with_capacity(init_cap);
    let mut fstate = ZstdFrameState::new();

    loop {
        let (Some(&h0), Some(&h1), Some(&h2)) =
            (data.get(pos), data.get(pos + 1), data.get(pos + 2))
        else {
            return Err(err("truncated zstd block header"));
        };
        pos += 3;
        let bhdr = (h0 as u32) | ((h1 as u32) << 8) | ((h2 as u32) << 16);
        let last_block = (bhdr & 1) != 0;
        let block_type = (bhdr >> 1) & 3;
        let block_size = (bhdr >> 3) as usize;
        if block_size > ZSTD_MAX_BLOCK_SIZE {
            return Err(err("zstd block exceeds 128 KiB"));
        }

        let prev_len = out.len();
        match block_type {
            0 => {
                let raw = data
                    .get(pos..pos.saturating_add(block_size))
                    .ok_or_else(|| err("truncated zstd raw block"))?;
                pos += block_size;
                check_bomb_budget(
                    "zstd",
                    frame_comp_len,
                    out.len().saturating_add(raw.len()),
                    total_out_so_far,
                    max_total_bytes,
                    max_ratio,
                )?;
                out.extend_from_slice(raw);
            }
            1 => {
                let &fill = data.get(pos).ok_or_else(|| err("truncated zstd rle block"))?;
                pos += 1;
                check_bomb_budget(
                    "zstd",
                    frame_comp_len,
                    out.len().saturating_add(block_size),
                    total_out_so_far,
                    max_total_bytes,
                    max_ratio,
                )?;
                out.resize(out.len().saturating_add(block_size), fill);
            }
            2 => {
                let cblock = data
                    .get(pos..pos.saturating_add(block_size))
                    .ok_or_else(|| err("truncated zstd compressed block"))?;
                pos += block_size;
                zstd_decode_compressed_block(
                    cblock,
                    &mut fstate,
                    &mut out,
                    frame_comp_len,
                    total_out_so_far,
                    max_total_bytes,
                    max_ratio,
                )?;
            }
            _ => return Err(err("reserved zstd block type 3")),
        }

        if let Some(produced) = out.get(prev_len..) {
            for chunk in produced.chunks(DECOMP_CHUNK_SIZE) {
                on_chunk(chunk);
            }
        }

        if last_block {
            break;
        }
    }

    Ok((frame_end, out.len()))
}
